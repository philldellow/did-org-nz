# Architecture and trust boundaries

This is a modular Node24 application with SQLite WAL databases, isolated container roles and three security origins. SQLite was chosen for a single modest operator and portable, low-memory deployment; it is not a claim of arbitrary horizontal scaling. Migrations are numbered in the `migrations` table. Credentials and keys use maintained JOSE/OpenWallet libraries and native OpenSSL, not handwritten primitives.

```mermaid
flowchart LR
  O[Owner offline operator CLI and PQ key] -->|exact signed approval| I[Issuer accounts and approved subjects]
  W[Separate browser wallet origin / client CryptoKey] -->|OpenID4VCI holder proof| I
  I -->|ML-DSA credential| W
  W -->|consented OpenID4VP holder presentation| V[Separate relying party / own request key]
  T[Owner pinned PQ trust anchor] --> V
  I -->|signed trust and bitstring status| V
  V -->|short opaque session / fresh status| H[Protected human page]
  M[Approved machine / local holder key] -->|VP then RFC9449 DPoP| V
  V --> A[Read-scoped protected API]
```

An account authenticates to enrollment/admin UI. A subject is a stable URN. A holder proves a separate cryptographic key. An issuer vouches for approved claims under a recorded local assurance process. A verifier's independently configured trust, profile, claims/scopes, time and status policy decides access. Valid signatures do not imply government identity proof or administrative authority.

Strict issuer signing, verifier requests, operator approval, holder keys, account-session secrets and TLS keys are separate. Compose never mounts the operator or CA private key into application containers. The strict RP has a dedicated database, only public anchor/deployment/checkpoint files, and its own request key. Browser holder keys/credentials stay in IndexedDB; non-extractability does not prevent compromised wallet-origin code invoking the key. All wallet assets are self-hosted. The host, software supply chain and browser delivery remain trusted.

The owner imports the PQ public anchor through an independently authenticated channel. Signed trust bundles contain a deployment identity, increasing version, issuer/key purposes/algorithms/profile, verifier request key and bounded access/status policy. Verifier and wallet persist highest accepted version+digest. HTTPS/DNS discovery cannot silently replace the anchor. Restoring an old host/database or clearing wallet storage loses local checkpoint knowledge; an independently retained latest checkpoint is needed to detect rollback.

PQ profile `pq-strict-v1`: ML-DSA-87 compact JOSE (`AKP`, RFC9964), direct VC2 JSON body with `vc+jwt`, JWT holder proof, OpenID4VCI1.0, OpenID4VP1.0 pre-registered signed requests/DCQL/direct_post and application-specific permitted types/scopes. Full claims are disclosed; selective disclosure is not claimed. The `jwt_vc_json` OpenID format label is tested with direct VC2 body; it is not SD-JWT VC or a Data Integrity suite. Strict verification never falls back to ES256.

Classical `wallet-interop-v1`: separate ES256 issuer/RP keys, compatibility-only permissions, did:jwk holder identifier for the tested independent wallet, plus stable URN `subjectId`. Independent walt.id is API custodial. Optional service definitions and exact protocol results are separate; it cannot issue or grant strict authority. Revocation links subjects/holder keys in the central approved-record policy, including both profiles.

Issuer and status URLs currently use localhost HTTPS. No public did:web publication is claimed. The documented compatibility DID method is did:jwk (the public JWK is encoded in the identifier); resolving it establishes a key, not issuer trust or real-world identity. A future did:web deployment must retain the domain/keys and pinned trust, and explicitly depends on registrar/DNS/CA/host administration.

Normal issuer rotation retains historical public keys for unexpired credentials; compromise marking overrides history. Sensitive changes require owner PQ approval. Operator key loss can restore the original encrypted backed-up key; authenticated replacement of a compromised/lost owner anchor without its recovery package is not implemented. No ordinary account reset can become a replacement strict signing authority.

Proxy HTTPS is TLS1.3, measured hybrid X25519MLKEM768 with classical ECDSA P384 certificate authentication. Docker internal legs are plaintext on the private identity network. Public phone/domain routing and browser trust are separate acceptance items. Azure was unnecessary; no incremental Azure resources were created. Stop/start, encrypted backup and migration procedures are in OPERATIONS.md.
