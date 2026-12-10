# Welcome to both Man and Machines!

This is the source of [did.org.nz](https://did.org.nz/): a working identity platform where people and software both prove who they are with **post-quantum signatures**. It is running now, and you can try it with nothing but a phone and a computer.

- A person gets a signed token in a wallet on their phone and uses it to sign in somewhere else.
- A machine gets a signed credential bound to its own key and uses it to call an API.
- The site that lets them in checks everything itself and holds none of the issuer's keys.
- Every signature that asserts identity is ML-DSA-87 (NIST FIPS 204). There is no fallback to RSA or elliptic curves.

## Try it in a minute

You need an Android phone with current Chrome or Edge, and a computer.

1. **Phone:** open [did.org.nz/try](https://did.org.nz/try), tap **Try it yourself**, then **Get my demo token**.
2. **Computer:** open the hidden page the demo points you to. It shows a QR code instead of its content.
3. **Phone:** tap **Scan the QR on the computer**, tick the box, tap **Share and sign in**.
4. **Computer:** type the six-digit code from the phone. The QR code is replaced by the page.

No sign-up, no password, nothing to install. The demo account has a made-up name and is thrown away afterwards.

The hidden page lives on a different website, built separately, that trusts did.org.nz only through standard OpenID Connect and the public keys it fetches. That is the point of the demonstration: one site issues, another site relies, and the person's phone sits between them.

## Then try to break it

- **Say no.** Scan the unlock QR and choose Cancel. Nothing is shared and the page stays shut.
- **Wait.** A QR code is good for two minutes and for one use.
- **Send the QR to a friend.** If they approve it with their own token, the page still does not open for you: the code appears on their phone, not yours.
- **Copy the token.** It is useless without the key in the phone, and that key cannot be exported.
- **Type the wrong code.** Three wrong codes end the attempt.

## What is in here

| Part | What it does |
|---|---|
| **Issuer** (`src/issuer.mjs`) | Accounts, enrolment requests, and credential issuance over OpenID4VCI. Publishes signed trust and revocation status. |
| **Browser wallet** (`public/wallet.*`) | Makes a non-exportable ML-DSA-87 key in the browser, collects credentials, shows each request and asks before sharing. Includes its own QR scanner. |
| **Relying party** (`src/verifier.mjs`) | Asks for a presentation over OpenID4VP, verifies signatures, holder binding, expiry and live revocation, and holds no issuer keys. |
| **OpenID Connect provider** (`src/provider.mjs`) | "Sign in with did.org.nz" for any application that speaks standard OIDC. ID tokens are signed with ML-DSA-87. |
| **Machine client** (`scripts/machine.mjs`) | A service enrols its own key, collects a credential and calls an API with DPoP proof of possession. |
| **Operator tools** (`scripts/operator.mjs`, `scripts/key-ops.mjs`) | Every change of authority is reviewed and then signed with an owner key that never sits on the server. |
| **Backup and recovery** (`scripts/backup.mjs`, `scripts/recovery-anchor.mjs`) | Encrypted backups with signed checkpoints, and recovery if the owner key is lost or compromised. |

### People

An approved person's credential is issued only after the operator reviews the exact request and signs the approval with a post-quantum key held offline. The walk-up demo uses a second, clearly labelled kind of token, a *demo visitor*, issued under a standing policy the owner signs in advance: so many a day, for so long, saying plainly that nobody has vouched for the holder. A visitor token is never accepted where an approved person is required.

### Machines

A machine credential names a responsible owner and a purpose, is bound to a key the machine generated itself, and is limited to a scope. Each API call carries a fresh DPoP proof (RFC 9449) signed by that key, so a copied credential or access grant is useless on its own. Revoke the credential and the next call fails.

## What "post-quantum" means here, exactly

**Signatures.** Credentials, presentations, sign-in requests, trust bundles, revocation lists, operator approvals and OIDC ID tokens are all signed with ML-DSA-87, the highest parameter set of the NIST standard. A relying party pins the owner's public key itself; DNS or HTTPS alone cannot replace it. If a browser cannot make ML-DSA signatures, the wallet says so and stops.

**Encryption in transit.** Connections to the live sites negotiate hybrid post-quantum key agreement (X25519 with ML-KEM-768) with browsers that support it, which current Chrome, Edge and Firefox do.

**What is not claimed.** The sites' TLS certificates are still classical, because that is what certificate authorities issue today. The network edge terminates TLS and can read traffic. Tokens and stored data are not separately post-quantum encrypted. Post-quantum signatures prove who signed something and that it was not changed; they do not by themselves keep a stolen device safe.

## Standards used

- W3C Verifiable Credentials Data Model 2.0, secured as JWTs
- OpenID for Verifiable Credential Issuance 1.0 and OpenID for Verifiable Presentations 1.0 (DCQL, signed requests)
- OpenID Connect, authorization code flow with PKCE
- ML-DSA in JOSE (RFC 9964, `AKP` keys)
- DPoP (RFC 9449) for machine access
- W3C Bitstring Status List for revocation

Cryptography and protocol handling use maintained libraries ([jose](https://github.com/panva/jose), [oidc-provider](https://github.com/panva/node-oidc-provider), the OpenWallet Foundation's OpenID4VC libraries) and the platform's native implementations. Nothing here is a hand-written primitive.

## Honest limits

- This is a public test lab. It has not been independently audited or certified, and it does not establish government-verified identity.
- The browser wallet is a development wallet: the key cannot be exported, but there is no separate unlock, so anyone who can use the browser profile can use the key.
- iPhone browsers cannot make ML-DSA signatures yet, so the browser wallet does not work there. The demo has been run on Android in Edge.
- Existing third-party wallet apps do not sign with ML-DSA. A separate, clearly labelled classical profile exists for interoperability testing; it is switched off on the public site and can never grant strict access.
- The demo's QR code is a bearer secret for two minutes; the six-digit code is what ties a sign-in to the screen that started it.

## Run it yourself

Prerequisites: Node 24.22.3 or later, pnpm 11, Docker with Compose, and OpenSSL. No paid identity service is needed.

```powershell
pnpm install --frozen-lockfile
.\scripts\bootstrap.ps1 -TrustLocalCa      # Linux: sh scripts/bootstrap.sh
```

That starts three origins on your own machine with a local certificate authority that only your browser is told to trust:

- `https://localhost:8780` issuer: accounts and the approval queue
- `https://localhost:8781` wallet
- `https://localhost:8782` relying party and sign-in demo

No administrator exists until you create one, from the machine itself:

```powershell
node scripts/operator.mjs bootstrap --email you@example.org --password-file C:\private\owner-password.txt --name "Your Name"
```

Approving a request is always review, then sign, then apply:

```powershell
node scripts/operator.mjs review --in operation.json
node scripts/operator.mjs sign --in operation.json --out approval.jws --confirm-digest <digest printed by review>
node scripts/operator.mjs apply --in approval.jws
```

Run the tests with `pnpm test`, or inside the built image with `pwsh -File scripts/test-in-container.ps1 tests/visitor.test.mjs`.

## Read more

- [A guide to follow: from a demo token to an unlocked page](docs/GUIDE.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Demo visitor tokens](docs/VISITOR-TOKENS.md)
- [The OpenID Connect provider](docs/OIDC-PROVIDER.md) and [adding "Sign in with did.org.nz" to an application](docs/OIDC-APPLICATIONS.md)
- [Issuer key rotation and algorithm changes](docs/KEY-OPERATIONS.md)
- [Owner key recovery](docs/ANCHOR-RECOVERY.md)

## Licence and credit

MIT. Copyright © 2026 Phill Dellow. Use it, change it, build on it; keep the copyright notice with it. Third-party components are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Designed and operated by Phill Dellow, [Dellow Consultancy](https://dellow.nz/).
