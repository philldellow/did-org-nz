# Visitor token teaching demo

This small local example shows the idea behind the did.org.nz walk-up demo:
an issuer signs a short-lived, made-up visitor claim for a holder key; the
holder signs a one-time response; a separate verifier checks both signatures,
the requested audience, the challenge, the visitor-only scope and replay before
opening a simulated protected page. The visitor claim says nobody vouched for
the holder. No real person, account, approval, recovery or production key is used.

```sh
pnpm install --frozen-lockfile
pnpm test
pnpm start
```

Requires Node 24.22.3 or later and pnpm 11. `jose` 6.2.19 provides ML-DSA-87
JWS handling. The Web Crypto API reports ML-DSA-87 as experimental in the
tested Node 24.22.3 runtime.
All keys are generated in memory and discarded when the process exits. The
verifier function receives only the issuer's public key. No server is opened,
no data is saved, and no network call is made during the flow.

This is an educational JWS example, not the did.org.nz site's source and not an
OpenID4VCI, OpenID4VP, wallet, DID method, revocation or deployable identity
service. To build a real system, use maintained protocol libraries and design
account, key custody, status, transport, trust and operational controls. The
live site and private platform are outside this sample.

The sample itself is MIT licensed by Phill Dellow. It does not change the
licence or privacy of the platform checkout. Dependency notices are supplied
by `jose` in its package.
