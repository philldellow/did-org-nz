# Architecture and trust boundaries

A modular Node 24 application with SQLite (WAL) databases, isolated container roles and three security origins. SQLite was chosen for a single modest operator and a portable, low-memory deployment; it is not a claim of horizontal scaling. Credentials and keys use maintained JOSE and OpenWallet Foundation libraries and the platform's native ML-DSA, not hand-written primitives.

```mermaid
flowchart LR
  O[Owner: offline operator tools and PQ key] -->|exact signed approval or standing policy| I[Issuer: accounts and approved subjects]
  W[Browser wallet on its own origin: non-exportable key] -->|OpenID4VCI holder proof| I
  I -->|ML-DSA-87 credential| W
  W -->|consented OpenID4VP presentation| V[Relying party: own request key, no issuer keys]
  T[Owner anchor pinned by the relying party] --> V
  I -->|signed trust bundle and status list| V
  V -->|short session, fresh status| H[Protected page]
  V -->|OpenID Connect ID token| A[Registered applications]
  M[Approved machine: its own key] -->|presentation, then DPoP| V
  V --> R[Scoped API]
```

## Who is who

An **account** signs in to the enrolment and administration pages. A **subject** is a stable identifier for an approved person or machine. A **holder** proves possession of a separate cryptographic key. The **issuer** vouches for approved claims under a recorded process. A **relying party** decides access from trust, profile, claims, scopes, time and revocation status that it checks itself. A valid signature does not imply government identity proofing or administrative authority.

## Separation of keys

Issuer signing, relying-party requests, operator approval, holder keys, session secrets and the OpenID Connect provider's token keys are all separate keys.

- The operator key and the recovery key are never mounted into the application containers.
- The relying party has its own database, its own request key and only public files from the issuer: the owner anchor, the deployment identity, the trust bundle and the recovery commitment.
- Browser holder keys and credentials stay in the browser's IndexedDB. The key cannot be exported, but that does not stop compromised code on the wallet origin from using it. All wallet assets are served from the wallet origin itself.
- The host, the software supply chain and the delivery of pages to the browser remain trusted.

## Trust

The owner's post-quantum public key, the **owner anchor**, reaches each client by a route other than the website where possible. The walk-up demonstration is the stated exception: there the wallet takes the anchor fingerprint from the site ([VISITOR-TOKENS.md](VISITOR-TOKENS.md)).

Signed trust bundles carry the deployment identity, an increasing version, the issuer keys with their purposes and algorithms, the relying party's request key and a bounded access and status policy. Relying party and wallet remember the highest version they have accepted. HTTPS or DNS alone cannot replace the anchor.

Restoring an old host or database, or clearing wallet storage, loses that memory. Detecting a rollback then needs an independently kept copy of the latest checkpoint.

A lost or stolen owner key is replaced through a recovery key committed in advance ([ANCHOR-RECOVERY.md](ANCHOR-RECOVERY.md)). No account password or classical sign-in can become a signing authority.

## Profiles

**Strict post-quantum, `pq-strict-v1`.** ML-DSA-87 in compact JOSE (`AKP` keys, RFC 9964); a VC Data Model 2.0 JSON body secured as `vc+jwt`; JWT holder proof; OpenID4VCI 1.0; OpenID4VP 1.0 with pre-registered signed requests, DCQL and `direct_post`. All claims in a credential are disclosed; selective disclosure is not claimed. Strict verification never falls back to a classical algorithm.

**Classical compatibility, `wallet-interop-v1`.** A separate stack with its own ES256 issuer and relying-party keys and compatibility-only permissions, for testing against existing wallets. It cannot issue or grant strict authority. It is not deployed on the public sites.

## People, visitors and machines

- An approved person's credential is issued only after the operator reviews the exact request and signs the approval.
- A demo visitor's token is issued under a standing policy the owner signs in advance, and is never accepted where an approved person is required.
- A machine credential is bound to a key the machine made, and each API call carries a DPoP proof (RFC 9449) from that key.

## OpenID Connect provider

The relying-party service also runs a standard OpenID Connect provider ([OIDC-PROVIDER.md](OIDC-PROVIDER.md)). Applications register once and receive ordinary tokens; the wallet presentation happens behind it. The provider holds its own token-signing keys and no issuer key.

## The public deployment

Three services run as separate containers from one image, each read-only, without capabilities, with memory and process limits, on an internal network with no route out:

| Origin | Service |
| --- | --- |
| `did.org.nz` | Issuer |
| `wallet.did.org.nz` | Browser wallet |
| `verify.did.org.nz` | Relying party and OpenID Connect provider |

A Cloudflare tunnel container is the only one with outbound access. Cloudflare's edge terminates TLS, so it can read traffic; connections negotiate the hybrid post-quantum group X25519MLKEM768 with browsers that offer it, and the certificates are classical. Traffic between the tunnel container and the services is plain HTTP on the internal network.

Normal issuer key rotation keeps historical public keys for unexpired credentials; marking a key compromised overrides history ([KEY-OPERATIONS.md](KEY-OPERATIONS.md)). Every change of authority needs an owner signature made with the operator key.
