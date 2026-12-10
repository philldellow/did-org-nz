# The OpenID Connect provider

Status: live at `https://verify.did.org.nz/oidc` since 6 December 2026, with applications registered by the operator only. It has had two independent read-only reviews and no audit. Treat it as a trial, not a production identity service.

## What it is for

An application that wanted "sign in with the did.org.nz wallet" directly would have to speak OpenID4VP, pin the owner anchor and follow trust bundles itself. Almost no ordinary software does. An OpenID Connect provider lets any standard application register once and receive standard tokens, while the platform keeps doing the wallet verification behind it.

```
application  --OIDC authorization code + PKCE-->  provider  --OpenID4VP + strict PQ checks-->  wallet
application  <--ID token / access token / refresh--  provider
```

Application authors should start with [OIDC-APPLICATIONS.md](OIDC-APPLICATIONS.md). This page covers design, operation and limits.

## Choice: the `oidc-provider` library, inside the relying-party service

| Option | Result |
| --- | --- |
| **`oidc-provider` 9.16.0 (chosen)** | MIT, an OpenID Certified implementation, by the author of the `jose` library already used here, three direct dependencies. Supports ML-DSA keys (`AKP`) for ID tokens. Runs in the existing Node 24 image. The login step is application code, which is exactly where the wallet presentation belongs. |
| Authentik | A full product (server, worker, PostgreSQL; about 2 GB RAM) with its own user database, password and email-recovery flows. It cannot use a wallet presentation as its login unless this platform is first an OIDC provider for it to federate to, and its password and email accounts would be a classical side door. Not used; nothing prevents adding it later as a client of this provider. |
| Keycloak, Zitadel, Ory Hydra | Same federation problem, heavier or headless. Not evaluated further. |

The library adds no new service, database engine or hostname. It is mounted in the relying-party service (`src/verifier.mjs`) under `/oidc`. That service already verifies presentations, pins the owner authority, holds no issuer keys and has its own database. The provider reuses its wallet sign-in and adds token-signing keys of its own.

## What it provides

- **Application registration.** Clients defined by the operator, plus RFC 7591 dynamic registration that needs an initial access token issued by the operator. Redirect addresses are exact-match and https only. PKCE is mandatory. Response type `code` only.
- **Standard tokens.** ID token, access token, refresh token, userinfo, revocation, discovery and a published key set, as the library implements them.
- **Sessions.** The provider's own session gives single sign-on across registered applications; `max_age` and `prompt=login` force a fresh wallet presentation; sign-out started by an application ends it.
- **Recovery.** There is no password to reset, deliberately. A person who loses a phone goes through loss and reissue (new holder key, owner approval, old credential revoked) and then signs in to every application as the same person. Applications need no recovery flow of their own. An email or password reset is not offered: a classical reset must not stand in for strict authority.

## Post-quantum policy (no silent fallback)

- Two provider signing keys with separate purposes: ML-DSA-87 and ES256. The algorithm is fixed **per registered application**; the default is ML-DSA-87. An application registered as post-quantum never receives a classical token, and the reverse. No other algorithm can be registered.
- Every sign-in, for either kind of application, is still a strict ML-DSA-87 wallet presentation verified under the pinned owner authority. Only the token handed to the application differs.
- A **classical (ES256) application is a compatibility surface.** Its tokens could be forged by a quantum-capable attacker and must not be accepted by strict resources. The token header names its algorithm; a verifier must pin the one it expects.
- An ML-DSA-87 ID token is about 6.4 kB (354 bytes for ES256). Applications that put ID tokens in cookies or URLs will not cope. That is a reason to register as classical knowingly, not for the provider to downgrade.
- Provider tokens never authorise issuance, key, trust or policy changes. Those remain owner-signed operator approvals.
- The provider adds to what a compromised relying-party host can do: it can mint tokens for registered applications. It still holds no issuer key and cannot issue credentials.

## How sign-in works

- `src/provider.mjs`: library configuration, a storage adapter on the relying party's SQLite store, key loading, and a forced public origin (request `Host` and forwarded headers are overwritten from configuration, never trusted).
- `src/verifier.mjs`: when `OIDC_PROVIDER=1`, the provider is mounted at `/oidc` and the sign-in page at `/interaction/<uid>`. Sign-in creates a wallet presentation request **tagged with that sign-in**. The completed presentation can finish only that sign-in and is consumed by it. Cross-site POSTs are refused.
- **Confirmation code.** When the wallet's presentation is accepted, the service tells the wallet alone a six-digit code and the application's name. The browser that started the sign-in must supply the code; three wrong attempts end it. Without this, someone could start a sign-in in their own browser, send the QR to a victim, and be signed in as the victim when the victim approved it.
- **Person or visitor.** Each application is registered for approved-person credentials or for demo visitor tokens (`--credential person|visitor`). The browser cannot choose, and neither kind is accepted for the other. For visitor applications the page gives consent itself, because the phone has already shown and agreed to the same disclosure.
- **Revocation reaches tokens.** The credential presented at sign-in is kept with the account record and verified again in full (trust, validity, fresh status list) for every token, refresh and userinfo response. A revoked or expired credential ends refresh and userinfo at once and signs the provider session out. ID and access tokens already issued remain valid at the application until they expire (10 minutes).
- **Each application sees its own identifier for a person** (pairwise subjects), derived from a secret in the provider key file, the host of the application's redirect addresses and the person's platform subject. Two applications on different hosts cannot match their users.
- Lifetimes: provider session 8 hours, access and ID tokens 10 minutes, refresh tokens and grants 14 days (rotating), authorization code 60 seconds, sign-in 10 minutes.

## Operating it

All commands are `node scripts/oidc.mjs <command>`, run in the operator context with the relying party's data and secrets directories.

| Command | What it does |
| --- | --- |
| `init` | Creates the ML-DSA-87 key, the ES256 key, the cookie key and the pairwise secret. Refuses to overwrite |
| `client-add --id --name --redirect <uri> [--profile pq\|classical] [--credential person\|visitor] --secret-out <file>` | Registers an application. The secret is written to the file and never printed |
| `client-list`, `client-remove` | Lists or removes applications. Removal ends that application's refresh tokens |
| `registration-token`, `registration-token-revoke` | Issues or cancels tokens for self-registration (post-quantum profile only) |
| `rotate-keys [--compromised yes]` | Replaces the signing and cookie keys |

To turn the provider on: run `init`, give the relying-party service `OIDC_PROVIDER=1` and a read-only mount of the key directory, and recreate the service.

### Replacing the signing keys

After `rotate-keys` and a restart, new ML-DSA-87 and ES256 keys sign. The pair they replaced stays in the published key set, and the previous cookie key stays accepted, until the next rotation, so sessions and tokens issued just before the restart keep working. A second rotation within 15 minutes is refused, because the running service may not have restarted onto the first.

**After a suspected key theft** use `rotate-keys --compromised yes` and restart. Nothing old is kept, everyone is signed out, and tokens signed by the stolen key stop verifying as soon as applications refresh the key set.

The key file is validated before it replaces the good one. Take a backup after `init` and after each rotation. The pairwise secret is never rotated: **losing or changing it changes who every application thinks each person is.**

Rotation is covered by automated tests. It has not been run against the live keys.

## Client libraries

- **`openid-client` 6.9.1 on Node 24** completed discovery, PKCE, state and nonce checks, code exchange, ID token validation, userinfo and refresh for both profiles, and validated ML-DSA-87 ID tokens with no special configuration. It has the same author as the provider library, so it says little about other vendors.
- **Python Authlib 1.6.5** validated ES256 ID tokens only after the application removed the post-quantum key from the published key set. Given the set as published it failed with `KeyError: 'AKP'` before looking at any signature. It does not support ML-DSA-87.
- **A separately built website**, dellow.nz, signs in against the live provider and verifies its ML-DSA-87 ID tokens in a Cloudflare Worker.

A classical application is therefore not automatically safe from the post-quantum key's presence. The standard gives one key-set address per provider, so the provider cannot serve a different set per application. Test an application's library before registering it.

## Known limits

- **The confirmation code does not stop a fake page that persuades the person to type the code there.** The wallet warns never to share it. Stronger binding would need the devices to prove they are near each other.
- Signing out at did.org.nz ends the browser session only. An application granted continued access (`offline_access`) keeps refreshing until its grant expires, the person signs in with a different credential, or the credential is revoked. A signed-in person can see and withdraw each application's access at `https://verify.did.org.nz/grants`.
- Signing in with a different credential for the same person (loss and reissue, or renewal) ends every session, grant and token previously held for that person, on all devices. While an old and a reissued credential both still verify, whoever signs in last ends the other's sessions; revoke the old credential first when a phone is lost.
- An issuer or status outage makes token, refresh and userinfo calls fail with a retryable server error. It does not sign people out. While the issuer is unreachable nobody can refresh.
- Replaced signing keys stay in the key file, private halves included, until the next rotation, because the library needs them to publish the old public keys.
- `response_mode=form_post`, and a return after sign-out to an application on another origin, are blocked by the service's `form-action 'self'` policy.
- Browser-only applications that call the token endpoint from page script on another origin are refused. Server-side and native applications work.
- An application whose redirect addresses span several hosts cannot register. Registrations that share a host share the person's identifier.
- Self-registration is limited to ML-DSA-87, `client_secret_basic` and https redirect addresses. A registration token can be used more than once for up to 24 hours.
- The relying party stores each signed-in person's credential (not their key). It is deleted 15 days after their last sign-in once no session, grant or token remains.
- Rate limiting is the service-wide limit per address. There is no limit per application.
- The findings of both reviews were fixed, but the fixes have not been reviewed again by anyone other than their author.

## Tests

`tests/oidc-provider.test.mjs` runs the real relying party and the real library against a synthetic issuer and keys over loopback, with the wallet simulated by signing the presentation. It covers:

- the provider being absent, with every route 404, unless enabled, and refusing to start without its exact key profile;
- discovery and the key set under the configured public origin even when the request forges forwarded headers;
- registration with secrets only in files; duplicate, plain-http and secretless registrations refused;
- sign-in refused without a wallet presentation, without the sign-in cookie, from another origin, with a presentation made for another sign-in, and on replay;
- the confirmation code: swapping, wrong, missing and cross-sign-in codes, and the three-attempt limit;
- ML-DSA-87 ID tokens verified with `jose` and rejected by a classical-only verifier; nonce binding; userinfo; refresh;
- revocation ending refresh, userinfo and single sign-on;
- key rotation across a restart, twice, with sessions, refresh tokens and old ID tokens still valid;
- sign-out, the access page, pairwise identifiers and record pruning.

`tests/visitor.test.mjs` covers the person and visitor split.
