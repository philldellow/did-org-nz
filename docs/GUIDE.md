# From a demo token to an unlocked page: a guide to follow

This guide walks through the demonstration that runs on the live sites: one website issues a signed token to a phone, and a second, separate website opens a hidden page for whoever holds that token. It then shows how to set up the same thing yourself.

The sequence in "Set it up yourself" is how the live sites were put together. It has not been repeated from start to finish on a clean machine by someone following this page.

## Who does what

| Party | On the live sites | What it holds |
| --- | --- | --- |
| Issuer | `did.org.nz` | The issuer signing key. Makes accounts and issues tokens |
| Wallet | `wallet.did.org.nz`, a page in the phone's browser | The holder's own ML-DSA-87 key, which cannot be exported, and the token |
| Sign-in provider | `verify.did.org.nz` | No issuer keys. Checks the token and gives applications a standard OpenID Connect sign-in |
| Relying website | `dellow.nz` | A client secret and its own session cookie. Never sees the token |

The relying website was built separately and knows the others only through OpenID Connect discovery and the public keys it fetches.

## Follow it once as a visitor

You need an Android phone with a current browser that can make ML-DSA-87 signatures (it has been run in Edge on Android), and a computer.

1. **Phone:** open `https://did.org.nz/try`, tap **Try it yourself**, then **Get my demo token**.
2. **Computer:** open `https://dellow.nz/unlock`. It shows a QR code where the page would be.
3. **Phone:** tap **Scan the QR on the computer**, tick the box, tap **Share and sign in**. The phone shows a six-digit code.
4. **Computer:** type the code. The hidden page opens.

## What happened at each step

**Getting the token**

1. The Try it page asks the issuer for a visitor account (`POST /api/visitor/start`). The issuer makes an account with a generated name and no password, and answers with a one-time ticket good for ten minutes.
2. The wallet page claims the ticket. That signs this one browser in as the visitor account.
3. The wallet makes an ML-DSA-87 key inside the browser and asks for enrolment.
4. The issuer issues a `DemoVisitor` credential bound to that key, through OpenID for Verifiable Credential Issuance with proof that the wallet holds the key. What the credential says is fixed by a policy the owner signed in advance, not by the request.

**Using the token**

5. The relying website redirects the computer's browser to the sign-in provider: an ordinary authorization-code request with PKCE, `state` and `nonce`.
6. The provider's page shows a QR code. It carries a signed presentation request tied to this one sign-in, good for two minutes and one use.
7. The wallet verifies the request, shows what will be shared and with which application, and waits for the person to agree.
8. The wallet sends a presentation signed with its own key. The provider checks the issuer's signature, the holder binding, expiry, live revocation status and the owner's signed visitor policy, against an owner key it has pinned itself.
9. The provider returns a six-digit code to the phone only. The computer that started the sign-in must type it. This is what ties the approval on the phone to the screen that asked; three wrong codes end the attempt.
10. The provider redirects back to the relying website with a code. The website's server exchanges it for an ID token signed with ML-DSA-87, validates it, sets its own short session cookie, and serves the hidden page.

## Set it up yourself

### 1. Run the platform

Follow "Run it yourself" in the [README](../README.md). You get an issuer, a wallet and a relying party on your own machine, and you create the first administrator from the machine itself.

### 2. Turn on the sign-in provider

It is off by default. In the relying party's operator context:

    node scripts/oidc.mjs init

This creates the provider's signing keys and refuses to overwrite existing ones. Then start the relying party with `OIDC_PROVIDER=1` and the key directory mounted read-only. [OIDC-PROVIDER.md](OIDC-PROVIDER.md) has the detail.

### 3. Open the demonstration with a signed policy

Nothing is issued to walk-up visitors until the owner signs a policy saying how many, for how long. Prepare, review, sign, install:

    node scripts/operator.mjs visitor-policy --out policy.json --validity 86400 --per-day 200 --total 2000 --days 30
    node scripts/operator.mjs review --in policy.json
    node scripts/operator.mjs sign --in policy.json --out policy.jws --confirm-digest <digest printed by review>
    node scripts/operator.mjs visitor-policy-install --in policy.jws

Sign within ten minutes of preparing. The issuer reads the installed policy on each use, so no restart is needed. Check that `/visitor-policy.jws` now answers and that the Try it button makes an account.

### 4. Register the relying website

    node scripts/oidc.mjs client-add --id my-hidden-page --name "My hidden page" --credential visitor --redirect https://example.org/unlock/callback --secret-out <a file outside any repository>

`--credential visitor` makes this application's sign-ins ask for a visitor token. The browser cannot choose that. The name appears on the visitor's phone beside the code. The secret is written to the file and never printed.

Set `DEMO_UNLOCK_URL` on the issuer to the address where visitors start on the relying website, so the Try it page can send them there.

### 5. Build the relying website

It needs a small server-side part, because a static page cannot keep a client secret or decide who may see a page. Three routes are enough:

1. **Start** (for example `/unlock`): make a PKCE verifier, `state` and `nonce`; keep them in a short-lived cookie that is HttpOnly, Secure and SameSite=Lax; redirect to the provider's `authorization_endpoint` with `scope=openid profile`.
2. **Callback** (for example `/unlock/callback`): check `state`; exchange the code at the token endpoint with `client_secret_basic`; validate the ID token's issuer, audience, expiry, nonce and signature; set your own session cookie; redirect to the hidden page.
3. **Hidden page:** serve it only when the session cookie verifies. It must not also exist as a static file anyone can fetch.

[OIDC-APPLICATIONS.md](OIDC-APPLICATIONS.md) lists the endpoints and claims and has a working Node example.

What you need to know to verify the ID token:

- It is signed with `ML-DSA-87`. The published key is `{"kty":"AKP","alg":"ML-DSA-87","pub":...}`, where `pub` is the base64url of the raw 2,592-byte public key.
- The signature is the raw 4,627-byte ML-DSA-87 signature over the ASCII bytes `header.payload`: pure ML-DSA, not pre-hashed, with an empty context string.
- The key set also holds an elliptic-curve key. Select by `kid` and `alg`; some libraries fail on a key type they do not know.
- Keys rotate. Fetch the set from `jwks_uri`; do not pin a key.
- Use a maintained ML-DSA implementation. Do not write the algorithm yourself.
- With `profile` the ID token carries `name`, `credential_type` (`DemoVisitor`), `assurance` and `assurance_profile`. The name contains punctuation: escape it.

Treat a successful sign-in as "holds a current visitor token" and nothing more. It is not identification. Keep your own session short, about 15 minutes, and do not use refresh tokens.

### 6. Test it

- Run the whole flow on a real phone before telling anyone about it.
- Allow for clocks. Phone and server rarely agree to the second; the platform allows 30 seconds. Keep the server's clock synchronised.
- `pwsh -File scripts/demo-stats.ps1` shows how far visitors got each day: started, claimed, enrolled, issued, unlock requested, wallet approved, unlocked, and each kind of refusal.

### 7. Close it

    node scripts/operator.mjs visitor-policy-remove

Issuing stops at once, and the provider refuses visitor tokens from its next check. [VISITOR-TOKENS.md](VISITOR-TOKENS.md) explains what withdrawal does and does not cover.

## Limits to keep in mind

- The demo wallet is a browser page with no unlock of its own. Anyone who can use that browser profile can use the key.
- A visitor's wallet trusts the owner fingerprint the website gave it. An approved person's wallet is meant to get it from the owner by another route.
- The QR codes are bearer secrets for a short time: whoever scans the first one gets the account, and the six-digit code is what protects the second.
- iPhone browsers cannot make ML-DSA signatures yet.
- There is no CAPTCHA, on purpose. The limits are 20 accounts an hour per network and the numbers in the signed policy.
- None of this has been independently audited.
