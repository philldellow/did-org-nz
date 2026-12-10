# OpenID Connect provider in front of the platform

6 December 2026. Status: **implemented in source behind an off-by-default switch and tested on the host; not reviewed independently, not in any built image, not deployed.** The live service (image 0.4.0) does not contain it. Owner request: "add an openID connect provider in front of it so that the provider handles app registrations standard tokens sessions and recovery".

## What it is for

Today an application that wants "sign in with the did.org.nz wallet" would have to speak OpenID4VP, pin the owner anchor and follow trust bundles itself. Almost no ordinary software does. An OpenID Connect provider (OP) lets any standard application register once and receive standard tokens, while this platform keeps doing the wallet verification behind it.

```
application  --OIDC authorization code + PKCE-->  provider  --existing OpenID4VP + strict PQ checks-->  wallet
application  <--ID token / access token / refresh--  provider
```

## Choice: the `oidc-provider` library, inside the relying-party service

| Option | Result |
| --- | --- |
| **`oidc-provider` 9.16.0 (chosen)** | MIT, OpenID Certified implementation, same author as the `jose` library already pinned here, three direct dependencies (`jose`, `koa`, `debug`), released 1 December 2026. Supports ML-DSA-44/65/87 keys (`AKP`) for ID tokens. Runs in the existing Node 24 image. The login step is application code, which is exactly where the wallet presentation belongs. |
| Authentik | Named in SPEC.md as optional. A full product (server, worker, PostgreSQL; about 2 GB RAM) with its own user database, password and email-recovery flows. It cannot use a wallet presentation as its login without this platform first becoming an OIDC provider for it to federate to, so it would be a second layer on top of the same work, and its password/email accounts would be a classical side door. Rejected for now; nothing here prevents adding it later as a client of this provider. |
| Keycloak, Zitadel, Ory Hydra | Same federation problem, heavier or headless. Not evaluated further. |

SPEC.md asks for "the smallest maintainable stack" and not to "add an unnecessary service solely because it supports a PQ algorithm". The library meets the request without a new service, database engine or hostname.

**Placement:** mounted in the relying-party service (`src/verifier.mjs`) under `https://verify.did.org.nz/oidc`. That service already verifies presentations, pins the owner authority, holds no issuer keys and has its own database. The provider reuses its wallet sign-in and adds token-signing keys of its own. No new DNS name or tunnel route is needed.

## How the four requested functions map

- **App registrations.** Operator-defined clients, plus RFC 7591 dynamic registration that requires an operator-issued initial access token. Redirect URIs are exact-match. PKCE is mandatory.
- **Standard tokens.** ID token, access token, refresh token, userinfo, revocation, discovery and JWKS, as the library implements them.
- **Sessions.** The provider's own session (cookie + stored record) gives single sign-on across registered apps; `max_age`/`prompt=login` force a fresh wallet presentation; RP-initiated logout ends it.
- **Recovery.** There is no password to reset, deliberately. The provider's `sub` is the platform's stable subject URN, not the wallet key. A person who loses a phone goes through the existing loss-and-reissue path (new holder key, owner PQ approval, old credential revoked) and then signs in to every registered app as the same `sub`. Applications therefore need no recovery flow of their own. An email/password reset is **not** offered: SPEC.md forbids a classical reset from standing in for strict authority.

## Post-quantum policy (no silent fallback)

- Two provider signing keys with separate purposes: ML-DSA-87 and ES256. The algorithm is fixed **per registered client** (`id_token_signed_response_alg`); the default for new registrations is ML-DSA-87. A client registered as PQ never receives a classical token and the reverse; algorithms outside these two cannot be registered.
- Every sign-in, for either kind of client, is still a strict ML-DSA-87 wallet presentation verified under the pinned owner authority. What differs is only the token handed to the application.
- A **classical (ES256) client is a compatibility surface**: its tokens are forgeable by a quantum-capable attacker and must not be accepted by strict resources. The token header names its algorithm, and a verifier must pin the one it expects. PQ-only resources of this platform keep requiring the wallet presentation or a PQ token, never a classical one.
- An ML-DSA-87 ID token is about 6.4 kB (354 bytes for ES256). Applications that put ID tokens in cookies or URLs will not cope; that is a reason to register as classical knowingly, not for the provider to downgrade.
- Provider tokens never authorise issuance, key, trust or policy changes. Those remain owner PQ-signed operator approvals.
- The provider adds to what the relying-party host can do if compromised: it can mint tokens for registered applications. It still holds no issuer key and cannot issue credentials.

## What is implemented

- `src/provider.mjs`: library configuration, storage adapter on the relying party's SQLite store (`oidc:*` records with their own expiry), key loading, forced public origin (request `Host`/forwarded headers are overwritten from configuration, never trusted), https-only redirect addresses for web applications, response type `code` only, PKCE required.
- `src/verifier.mjs`: when `OIDC_PROVIDER=1`, the provider is mounted at `/oidc` and the sign-in page at `/interaction/<uid>`. Sign-in creates an ordinary wallet presentation request **tagged with that interaction**; the completed presentation can finish only that interaction, is consumed by it, and does not open the demonstration's protected page. Consent is a separate explicit step. Cross-site POSTs are refused by the existing origin check.
- **Revocation reaches tokens.** The credential presented at sign-in is kept with the account record and re-verified in full (trust, validity, fresh status list) for every token, refresh and userinfo response. A revoked or expired credential ends refresh and userinfo immediately and signs the provider session out, so the next step is a new wallet presentation. Already-issued ID/access tokens remain valid at the application until they expire (10 minutes).
- `scripts/oidc.mjs`: `init` (creates the ML-DSA-87 key, the ES256 key and the cookie key; refuses to overwrite), `client-add`, `client-list`, `client-remove`, `registration-token`. Client secrets and registration tokens are written to a file the operator names and never printed.
- Lifetimes: provider session 8 hours, access and ID tokens 10 minutes, refresh tokens and grants 14 days (rotating), authorization code 60 seconds, interaction 10 minutes.

## Turning it on (done 6 December 2026 for an attended test; one throwaway application)

1. `node scripts/oidc.mjs init` with the relying party's `SECRETS_DIR`; keys land in `<secrets>/oidc/keys.json`.
2. Build an image containing the new dependency (0.5.0); 0.4.0 cannot run it.
3. In `deploy/compose.public.yaml`, give the verifier service `OIDC_PROVIDER: "1"` and a read-only mount of `<secrets>/oidc` at `/keys/oidc`; recreate the verifier. This restarts a live service and needs the owner's go-ahead.
4. Register applications with `client-add` (run against the verifier's data directory).

## Tested with an off-the-shelf client

`research/oidc-provider/client.test.mjs` drives the real relying party with `openid-client` 6.9.1 (discovery, PKCE, state and nonce checks, code exchange, ID token validation, userinfo, refresh) for both profiles: 2/2 on the host. The library validated ML-DSA-87 ID tokens without any special configuration (Node 24). Same author as the provider library, so it is not evidence about other vendors' clients; many will not accept ML-DSA-87 yet and would need the operator-registered classical profile. Not tested in a real browser or with another language's client.

## Replacing the provider's signing keys

```powershell
# One-off operator context (writes <secrets>/oidc/keys.json; prints key identifiers only):
docker compose -f deploy/compose.public.yaml -f deploy/compose.public.operator.yaml run --rm --no-deps -T --entrypoint node operator scripts/oidc.mjs rotate-keys
docker compose -f deploy/compose.public.yaml up -d --force-recreate verifier
```

New ML-DSA-87 and ES256 keys sign from the restart on. The pair they replaced stays in the published key set, and the previous cookie key stays accepted, until the next rotation, so browser sessions and tokens issued just before the restart keep working. Anything older is dropped. A second rotation within 15 minutes is refused, because the running service may not have been restarted onto the first. **After a suspected key theft** use `rotate-keys --compromised yes` and restart: nothing old is kept, everyone is signed out, and tokens signed by the stolen key stop verifying as soon as applications refresh the key set. The file is staged, flushed and renamed; it is validated before it replaces the good one. Applications fetch the key set themselves; one that caches it for a long time may reject new tokens until it refreshes. The sequenced server backup includes the provider key file (everything under the secrets directory except the backup password); take a backup after `init`, `add-pairwise-salt` and each rotation. Sequence 4 predates the provider keys.

### A second vendor: Python Authlib 1.6.5 (finding)

Same test file, ID token validation only (the test supplies the token and key set; Authlib did not drive the browser steps). Result on the host:

- **Classical (ES256) tokens validate**, with nonce and issuer mismatches refused, **but only after the application removes the post-quantum key from the published key set.** Given the key set as published, Authlib fails with `KeyError: 'AKP'` before it looks at any signature: its key-set parser does not skip key types it does not know.
- **ML-DSA-87 tokens are not supported** by that library.

So a classical application is not automatically safe from the post-quantum key's presence: libraries that parse every published key strictly will break until they learn the `AKP` key type or the application filters the set. The standard gives one key-set address per provider, so the provider cannot serve a different set per application. Tell classical application authors this up front; test their library before registering them.

## Known limits

- Signing out at did.org.nz ends the browser session only. An application that was granted continued access (`offline_access`) keeps refreshing until its grant expires (14 days), the person signs in with a different credential, or the credential is revoked. This is the standard behaviour. From 0.5.3 a signed-in person can open `https://verify.did.org.nz/grants` to see each application that holds access and withdraw it; withdrawal ends that application's codes and tokens at once (tested; page not yet seen in a browser). It needs the provider browser session, so after signing out a person signs in to any application first.
- While an old and a reissued credential for the same person both still verify, whoever signs in last ends the other's sessions. Only revoking the old credential at the issuer stops the old holder; do that first when a phone is lost.
- Replaced signing keys stay in the key file (private halves included) until the next rotation, because the library needs them to publish the old public keys.
- `response_mode=form_post`, and a post-sign-out return to an application on another origin, are blocked by the service's `form-action 'self'` policy. The library's self-submitting page used for sign-out without a session and for switching person works: the library adds that script's hash to the policy header (tested).
- Stored credentials of people with no remaining session, grant or token are deleted 15 days after their last sign-in (sweep every 10 minutes; a failing sweep is audited as `oidc-sweep-failed`); they simply sign in again.
- **Open, serious: QR/session swapping (found by the independent review).** Someone can start a sign-in in *their own* browser, send the resulting QR or wallet link to a victim, and if the victim approves it on their phone the attacker's browser is signed in as the victim. The interaction binding does not prevent this: it ties the presentation to the attacker's own sign-in. The demonstration page always had this exposure for a five-minute page; with the provider the prize is an eight-hour session at every registered application and fourteen-day refresh tokens. The installed wallet (release 7) cannot show which application is asking, and its strict parser rejects unknown request fields, so the fix needs a wallet release: show the application name and a short code on both devices and have the person confirm they match. **Mitigation (deployed in 0.5.1 and native release 9; one attended sign-in passed; fixes after review not re-reviewed):** when the wallet's presentation for a provider sign-in is accepted, the service tells the wallet alone a 6-digit code and the application name; the browser that started the sign-in has to supply that code (three attempts). An attacker who sent their own QR holds the browser but not the code. This does not stop a fake page that persuades the person to type the code there; the wallet warns never to share it. Do not enable the provider for anything of value until this is deployed, in the installed wallet, and reviewed.
- Self-registration is limited to ML-DSA-87, `client_secret_basic`, https redirect addresses and no server-fetched client documents; classical applications are registered only by the operator. A registration token is multi-use for up to 24 hours; `registration-token-revoke` cancels all outstanding ones.
- An issuer or status outage makes token, refresh and userinfo calls fail with a server error (retryable) rather than signing people out; only a definite refusal (revoked, expired, untrusted) ends access. While the issuer is unreachable nobody can refresh.
- Signing in with a different credential for the same person (loss and reissue, or renewal) ends every session, grant and token previously held for that person, on all devices.
- `response_mode=form_post` and possibly cross-origin post-logout redirects are blocked by the service's content security policy (not verified in a browser).
- Browser-only applications (public clients calling the token endpoint from page script on another origin) are refused by the origin check. Server-side and native applications work.
- From 0.5.3 every application receives its own identifier for a person (pairwise subjects), derived from a secret in the provider key file, the host of the application's redirect addresses and the person's platform subject. Two applications on different hosts cannot match their users; registrations sharing a host share the identifier. The secret is never rotated, not even by `rotate-keys --compromised yes`: **losing or changing it changes who every application thinks each person is**, so the key file must be in the backup. An application whose redirect addresses span several hosts cannot register.
- Error, sign-out confirmation and signed-out pages are the site's own (in source after 0.5.1; not yet deployed, not seen in a browser).
- One provider key of each kind; rotation procedure not written. Losing `keys.json` invalidates all sessions and tokens; it holds no identity authority and can be regenerated.
- The relying party now stores each signed-in person's credential (not their key) for as long as their account record exists; previously it kept it for five minutes. There is no pruning of account records yet.
- Rate limiting is the service-wide per-address limit; there is no per-client limit.
- Memory: the relying party runs with a 96 MiB heap and a 160 MiB container limit; measured only in host tests so far.
- One independent read-only review (2 high, 2 medium, 10 low): all addressed in code except QR/session swapping above; the fixes themselves have not been re-reviewed. Not tested with a third-party OIDC client library or a real browser.

## Evidence so far

`research/oidc-provider/spike.test.mjs` (synthetic in-memory keys, loopback only, Node 24.22.3, library 9.16.0): discovery and JWKS with no private members; ML-DSA-87 ID token for a strict client verified with `jose` and rejected by a classical-only verifier; ES256 token for a compatibility client rejected by a PQ-only verifier; nonce, PKCE required, code replay refused and revoking everything issued from it; refresh keeps the algorithm; one wallet login serves a second app through the provider session; a fresh browser or `max_age=0` forces a new login; dynamic registration refused without an initial access token, `none`/`RS256` refused, default ML-DSA-87; userinfo; revocation. The login step in the spike is a stub standing in for the verified wallet presentation.

`tests/oidc-provider.test.mjs` (real `startVerifier`, real library, synthetic issuer and keys over loopback; the wallet is simulated by signing the presentation): provider absent and all its routes 404 unless enabled; refuses to load without the exact two-key profile; discovery and JWKS under the configured public issuer even when the request forges forwarded headers; operator client registration with secrets only in files, duplicate/plain-http/secretless registrations refused; the sign-in page; login refused without a wallet presentation, without the interaction cookie, from another origin, with a presentation made for the demonstration page or for another interaction, and on replay; consent refused before sign-in or without an explicit allow; ML-DSA-87 ID token verified with `jose`, `sub` equal to the platform subject, nonce bound, rejected by a classical-only verifier; userinfo claims; wrong client secret; single sign-on to a classical application with exactly one wallet presentation; refresh; credential revocation ending refresh, userinfo and single sign-on; cancel; missing PKCE, other response types, unknown redirect address and unknown client refused; developer self-registration only with the operator's token and only within the algorithm rule; removing an application ending its refresh tokens.
