# Owner-anchor recovery

Status: live for the server side of did.org.nz since 6 December 2026. A generation 1 recovery key is committed, the sites publish the commitment and the relying party has pinned it. No succession has ever been performed on the live deployment; that path is tested with synthetic keys only.

## What this is for

Every client pins one owner anchor (ML-DSA-87). Without a remedy prepared in advance, losing that key or having it stolen leaves only one path: stop, and enrol everything again under a new trust package. This platform uses an offline recovery key committed in advance instead.

- **Recovery commitment** (`recovery-commitment+jwt`): the current anchor signs a statement naming a recovery public key and a generation. It is a separate published object, not a trust-bundle field, because a strict client rejects trust bundles with fields it does not know. Committing therefore cannot break a wallet that is already deployed.
- **Anchor succession** (`anchor-succession+jwt`): the recovery key signs a statement naming the new anchor, the next recovery key, a minimum trust version and a reason (`compromise`, `loss`, `rotation`). The recovery key is single use: each succession retires it and names its successor.

Both are standard JWS through the same maintained JOSE library. ML-DSA-87 is used for the recovery key as well; SLH-DSA was evaluated earlier and is not available through the pinned JOSE stack, so the recovery key is **not** a different algorithm family from the anchor.

## What a client does (`src/authority.mjs`)

1. On seeing a commitment signed by its pinned anchor, it pins the recovery key and generation.
2. From then on the anchor alone cannot change the pinned recovery key. A different commitment under a valid anchor signature is rejected.
3. A succession for the pinned generation, signed by the pinned recovery key, moves the client to the new anchor and next recovery key, and sets a trust-version floor (bounded at 2^31). Each of the four keys involved must be distinct, and a key this client has seen retired cannot return. Trust-version checkpoints recorded under the retired anchor are dropped at that moment, so a compromised anchor cannot pre-poison clients with an enormous version and block its own replacement.
4. A client that never pinned a commitment cannot authenticate a succession. It stays on the old anchor and fails closed once trust is signed by the new one. It needs a fresh, independently delivered setup.

## Limits that matter

- **Commit before trouble.** An attacker who holds the anchor before clients have pinned a commitment can publish their own. The protection starts when each client first sees the genuine commitment.
- **Withholding.** A client that is prevented from seeing the succession keeps trusting the old anchor for as long as an old-anchor trust bundle is unexpired (up to 365 days). Succession removes the old anchor only for clients that receive it.
- **Losing the recovery key** leaves pinned clients with no way to change anchor or recovery key except fresh setup. Losing both keys is unrecoverable by design; no account password or classical sign-in substitutes.
- **A relying party or machine client that never pinned** (for example a relying party first started after the succession with a stale database) fails closed and has no reset tool; it needs deliberate re-provisioning. With the default single data directory the relying party's pin sits beside `anchor.json`, so it guards against mistakes more than against someone who controls that directory.
- The host tool checks the length of the stored succession history, not each historical signature (it no longer holds the original anchors).
- `mode 0600` on generated key files has no effect on Windows; protect them with the media and folder you choose.
- **Recovery-key theft** lets the thief replace the anchor. Keep it offline, apart from the operator key, the host, and the backups.
- **Same algorithm family** for anchor and recovery key.
- Issuer keys are carried forward unchanged by a succession and must then be reviewed under the new anchor.

## Commit a recovery key (while the anchor is trusted)

```powershell
# 1. Generate on a machine you trust; move the private file to offline media straight away.
node scripts/recovery-anchor.mjs generate --out <offline-media>\recovery-g1.json
# 2. Only the PUBLIC file comes to the operator host.
node scripts/key-ops.mjs prepare --action commit-recovery-anchor --recovery-public recovery-g1.json.public.json --out commit.json
node scripts/operator.mjs review --in commit.json          # check recoveryThumbprint against step 1
node scripts/operator.mjs sign --in commit.json --out commit.jws --confirm-digest <reviewedFileSha512>
node scripts/key-ops.mjs apply --in commit.jws
```

**Docker Desktop on Windows does not bind-mount removable drives.** `-v E:\:/stick` silently gives the container a directory on Docker's own virtual disk, so a key "written to the stick" stays on the PC (observed 6 December 2026; that key was overwritten, deleted and never used). When running the tool in a container, generate into a RAM tmpfs and stream to the stick, then check from Windows that the files are there:

```powershell
cmd /c "docker run --rm --network none --user 1000:1000 --read-only --cap-drop ALL --tmpfs /tmp:size=16m,noexec,nosuid,uid=1000 did-platform:<version> sh -c ""node scripts/recovery-anchor.mjs generate --out /tmp/recovery-g1.json >/dev/null 2>&1 && tar -cf - -C /tmp recovery-g1.json recovery-g1.json.public.json"" | tar -xf - -C E:\"
```

The approval expires after 120 seconds and is consumed once. Apply writes `DATA_DIR/recovery-commitment.jws`; the trust bundle does not change. A second commitment is refused everywhere: only the recovery key can change it.

## Replace the anchor (loss or compromise)

```powershell
node scripts/recovery-anchor.mjs generate --out <new operator key location>\anchor-g2.json
node scripts/recovery-anchor.mjs generate --out <offline-media-2>\recovery-g2.json
node scripts/recovery-anchor.mjs prepare-succession --new-anchor anchor-g2.json.public.json --next-recovery recovery-g2.json.public.json --reason compromise --min-trust-version <above anything the attacker may have published> --out succession.json
node scripts/recovery-anchor.mjs review-succession --in succession.json
# Where the recovery key is held (needs copies of the public deployment.json, anchor.json, trust.jws, recovery-commitment.jws):
node scripts/recovery-anchor.mjs sign-succession --in succession.json --recovery-key <offline-media>\recovery-g1.json --confirm-digest <reviewedFileSha512> --expect-new-anchor <thumbprint generate printed for anchor-g2> --expect-next-recovery <thumbprint generate printed for recovery-g2> --out succession.jws
# On the operator host:
node scripts/recovery-anchor.mjs apply-succession --in succession.jws --new-operator-key anchor-g2.json
```

Write down the two thumbprints `generate` prints and carry them yourself to wherever you sign. The proposal file may have been prepared, or altered, on a compromised host; `sign-succession` shows the operation and refuses unless it names exactly those two keys. Keys already serving the deployment, and keys retired by an earlier succession, are refused.

`apply-succession` verifies the succession against the committed recovery key and checks that the new operator key really is the named anchor. It records everything in a public journal (`anchor-succession.pending.json`), then: retires the old operator key file to `operator/key.retired-g<N>.json` if one exists (after a loss there may be none), installs the new one, writes the trust bundle signed by the new anchor at or above the floor, the next-generation commitment, the new `anchor.json`, sets aside the old backup head, and **last** publishes `anchor-succession.json`, which is what moves remote clients. If it is interrupted, every other command refuses to run and re-running `apply-succession` with the same two inputs completes it. It then lists what remains:

1. Restart issuer and relying-party services. (The issuer reads the anchor per request and the relying party re-checks every minute, so the retired anchor stops authorising approvals without a restart; restart anyway to clear in-memory state.)
2. Review issuer keys under the new anchor (`rotate`, `compromise-key`).
3. Take a new backup at once: the backup sequence restarts under the new anchor and previously kept heads no longer apply.
4. If you run the native Android wallet, re-issue its release delegation under the new anchor and move its installer ledger. `apply-succession` archives `anchor.retired-g<N>.json` and `recovery-commitment.retired-g<N>.jws` for this. The native wallet and its installer tools are not in this repository.
5. Give clients that never pinned the commitment a fresh, independently delivered setup.

## What follows a succession today

| Component | Follows a succession | Notes |
| --- | --- | --- |
| Operator tools (`key-ops.mjs`, `recovery-anchor.mjs`, `operator.mjs`) | Yes | Tested through the real review-and-sign gate |
| Relying party (`src/verifier.mjs`) | Yes | Pins the anchor and recovery key in its own database and refuses a replaced `anchor.json` without a succession. Live and pinned at generation 1. In `deploy/compose.public.yaml` it sees single-file mounts: at a succession, add a mount for `anchor-succession.json` and recreate the service |
| Machine client (`scripts/machine.mjs`) | Yes | Pins on first contact; `machine.mjs trust` reports the pinned state |
| Issuer (`src/issuer.mjs`) | Serves the objects | Uses the provisioned `anchor.json`, read on each request |
| Classical compatibility verifier | Yes, in source | Same pinning as the relying party (`src/authority-host.mjs`). **`compose.compat.yaml` does not mount `recovery-commitment.jws` or `anchor-succession.json`** (commented mounts are in the file), so as shipped that verifier pins no recovery key and would refuse to serve after a succession. The service has never been run through a succession. A database first opened after a succession starts from the new anchor and does not apply that succession's floor |
| Browser wallet | Yes | Pins the published commitment on first contact after setup and follows successions, using the same implementation as the server (`public/authority-core.js`). It records a pin or a succession before judging the trust bundle, runs one refresh at a time and refuses a write if another tab moved the state. The real page has been run in headless Microsoft Edge against a loopback stand-in issuer with synthetic keys. Not done: a succession on the live site, on a phone browser, or in any browser other than Edge |
| Native Android wallet | Yes, tested off the device | Not in this repository. No succession has been run on a phone |

A browser wallet that never pinned a commitment cannot be moved to a new owner key. It refuses a setup QR for a different key, so it must be cleared and set up again, which loses its holder key and credential. This is deliberate: a re-pointing path would let someone who controls the site and supplies a false setup QR capture a wallet that still holds a credential.

## Tests

`tests/anchor-succession.test.mjs` (synthetic keys, real ML-DSA-87, loopback only): the commitment through the real operator gate and its refusals; forged, malformed, replayed, equivocating and downgraded successions; a commitment replaced by the anchor alone refused; stranded and fresh clients; two-generation chains; installation on the host and refusal of wrong keys or a second application; relying-party pinning against a replaced anchor file; machine clients following or stranding over HTTP; checkpoint poisoning by the old anchor before a succession; interrupted and resumed installation; a lost operator key; a proposal altered between preparation and signing; and the command-line tools end to end with no private material printed.

`tests/authority-edge.test.mjs` adds: key-encoding edge inputs; out-of-order and withheld history; steps forged by the anchor, by a stranger or by the next recovery key; a forged second step after a genuine first; a conflicting commitment after a succession; retired keys returning in either role; future-dated and below-floor successions; a client that never pinned; the 16-generation cap; and a relying party at generation 0 refusing a replaced anchor.

`tests/authority-browser-binding.test.mjs` checks that the browser's implementation decides the same as the server's on real ML-DSA-87 objects.

Not covered: any handling of physical offline media, and a real succession on the live deployment.
