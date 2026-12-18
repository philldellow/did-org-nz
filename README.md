# Run your own visitor token demo

Can someone sign in twice by copying a successful sign-in? Run this example
on your computer to see the first attempt succeed and the copy fail.

**This is a small terminal demo.** It simulates a protected page and prints
the result. The full did.org.nz website and wallet source code are private.
You can run this example without a phone, account or web server.

[Read the short program](./run.mjs) · [See how the checks work](./flow.mjs)

## 1. Get the files

[Download the ZIP](https://github.com/philldellow/did-org-nz/archive/refs/heads/main.zip)
and extract it. Open the folder containing `package.json` and `run.mjs`.
On Windows, click the File Explorer address bar, type `cmd` and press Enter.
On Mac or Linux, open a terminal in that folder.

If you use Git, you can skip the ZIP and run these two commands instead.

```sh
git clone https://github.com/philldellow/did-org-nz.git
cd did-org-nz
```

## 2. Check your tools

You need [Node.js](https://nodejs.org/en/download) 24.22.3 or later and
[pnpm](https://pnpm.io/installation) 11. We tested Node.js 24.22.3 with pnpm 11.25.0.

```sh
node --version
pnpm --version
```

If `node` is missing, install Node.js with npm and reopen your terminal.
If `pnpm` is missing, run `npm install --global pnpm@11.25.0`.

## 3. Run the demo

In the folder containing `package.json`, run these commands one at a time.

```sh
pnpm install --frozen-lockfile
pnpm start
```

The first command installs the one library the demo uses. The second runs
the example. Look for these two lines in your terminal.

```text
Protected page: opened for a demo visitor
Second use: Unknown request
```

**Both lines mean it worked.** The first sign-in used up a one-time request.
When the program sent the same signed answer again, the verifier had already
removed that request. That's why it said `Unknown request`.

The program then exits. No browser window opens. Run `pnpm start` again for
a fresh visitor and a new request. Node.js may also print an experimental
warning about ML-DSA-87, the signature algorithm used here.

## What happens in the code?

1. **Issue a token.** The issuer signs a five-minute visitor pass tied to the
   visitor's public key. The pass says nothing about the visitor's real identity.
2. **Answer a request.** The verifier sends a fresh random challenge. The
   visitor uses their private key to sign an answer for that verifier.
3. **Check the answer.** The verifier checks both signatures, the time limits,
   the visitor permission and the challenge. It accepts the answer once.

All three roles run in one process. The keys exist only in memory. The verifier
gets only the issuer's public key. Once installed, the demo runs offline.

Run `pnpm test` to check all three tests. They cover repeat attempts, the wrong
key, issuer or destination, an expired pass and a mismatched challenge.

## Which files should I open?

| File | What it does |
| --- | --- |
| [run.mjs](./run.mjs) | Start here to follow both sign-in attempts in order. |
| [flow.mjs](./flow.mjs) | Creates the keys, issues the pass and checks the signed answer. |
| [test.mjs](./test.mjs) | Shows what the verifier should accept or reject. |
| [package.json](./package.json) | Lists the commands and the signature library, `jose`. |
| [pnpm-lock.yaml](./pnpm-lock.yaml) | Records the exact library version and checksum so everyone installs the same code. You can leave it alone. |

The example uses signed tokens (JWS) for teaching. It doesn't implement
OpenID4VCI, OpenID4VP, a wallet or revocation. Keep it separate from real
accounts and access decisions.

The [MIT licence](./LICENSE) covers this example. The `jose` package includes
its own licence.
