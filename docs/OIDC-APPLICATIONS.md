# Adding "sign in with did.org.nz" to an application

6 December 2026. For application authors. The provider's own design, limits and operation are in [OIDC-PROVIDER.md](OIDC-PROVIDER.md). Status: the provider is live with test applications only; treat it as a trial, not a production identity service.

## What you get

A standard OpenID Connect provider. People sign in by approving a request in their did.org.nz wallet and typing a short code; there are no passwords. Your application receives an ID token saying which person signed in.

| Item | Value |
| --- | --- |
| Issuer | `https://verify.did.org.nz/oidc` |
| Discovery | `https://verify.did.org.nz/oidc/.well-known/openid-configuration` |
| Flow | Authorization code with PKCE (S256) only. No implicit or hybrid flow |
| Client authentication | `client_secret_basic` only |
| Scopes | `openid`, `profile`, `offline_access` |
| Claims | `sub`; with `profile`: `name` (when present), `assurance`, `assurance_profile`, `credential_type`. From 0.6.1 these are inside the signed ID token as well as at userinfo; in 0.6.0 and earlier they were at userinfo only |
| Token lifetimes | ID and access tokens 10 minutes; refresh token and grant 14 days, rotated on every use |
| Redirect addresses | `https` only, all on one host |

## Two token profiles: choose before you register

- **Post-quantum (default):** ID tokens are signed with ML-DSA-87 (`alg: "ML-DSA-87"`, key type `AKP`). Your OpenID library must support it. `openid-client` 6.9.1 on Node 24 validated these tokens with no special configuration in our test.
- **Classical compatibility:** ID tokens are signed with ES256. Only the operator can register an application this way, and the sign-in page tells the person the application uses classical tokens. The person's wallet sign-in is post-quantum either way; only what your application receives is classical.

**Check your library against the published key set first.** The key set at `jwks_uri` always contains both an `AKP` key and an `EC` key. Some libraries fail on a key type they do not know even when validating an ES256 token: Python Authlib 1.6.5 raised `KeyError: 'AKP'` in our test until the application filtered the `AKP` key out before handing the set to the library. If yours does the same, filter the set to `kty: "EC"` yourself.

## What `sub` means

- `sub` is specific to your application (more precisely, to the host of your redirect addresses). Another application on a different host receives a different value for the same person, so identifiers cannot be matched between applications.
- It stays the same when the person replaces a lost phone and is issued a new credential.
- It is not the person's wallet key, credential identifier or platform identifier, and none of those are given to applications.

## Things that will surprise you if you assume a password provider

- **Access can end between two requests.** The person's credential is re-checked on every token, refresh and user-info call. If it has been revoked or has expired, the call fails with `invalid_grant` or `401` and the person must sign in again.
- **A different credential ends earlier sessions.** When a person signs in with a reissued credential, every session, grant and token obtained with the previous one ends, at every application.
- **A server error is not a sign-out.** If the issuer's status service cannot be reached, token calls fail with a server error. Retry; do not discard the session.
- **Refresh tokens are single use.** Presenting one twice revokes the whole grant, by design. Serialise your refreshes.
- **People can withdraw your access** at `https://verify.did.org.nz/grants`. Your next refresh then fails.
- **Signing out at did.org.nz does not end `offline_access`.** It ends the browser session only.
- **No browser-only clients.** The token endpoint refuses calls from page script on another origin. Exchange the code on your server.
- `response_mode=form_post` is not available.

## Registering

Ask the operator. They register the application and give you a file holding `client_id`, `client_secret` and the issuer. Tell them the display name (1 to 40 letters, digits, spaces, dots, hyphens or underscores; it is shown on the person's phone beside the sign-in code), your redirect addresses, and whether you need the classical profile. Self-registration exists only with a short-lived token from the operator and only for the post-quantum profile.

## Minimal example (Node, `openid-client` 6)

```js
import * as oidc from "openid-client";

const config = await oidc.discovery(
  new URL("https://verify.did.org.nz/oidc"),
  clientId,
  undefined,
  oidc.ClientSecretBasic(clientSecret),
);

// Start: keep verifier, state and nonce in the person's server-side session.
const verifier = oidc.randomPKCECodeVerifier(),
  state = oidc.randomState(),
  nonce = oidc.randomNonce();
const start = oidc.buildAuthorizationUrl(config, {
  redirect_uri: "https://app.example/callback",
  scope: "openid profile",
  state,
  nonce,
  code_challenge: await oidc.calculatePKCECodeChallenge(verifier),
  code_challenge_method: "S256",
});
// redirect the browser to start.href

// Callback: currentUrl is the full URL the browser came back on.
const tokens = await oidc.authorizationCodeGrant(config, currentUrl, {
  pkceCodeVerifier: verifier,
  expectedState: state,
  expectedNonce: nonce,
  idTokenExpected: true,
});
const person = tokens.claims().sub;
```

This is the sequence exercised by `research/oidc-provider/client.test.mjs` against the real relying party with synthetic keys. It has not been run by an independent application against the live site.
