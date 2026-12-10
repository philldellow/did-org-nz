# Signed issuer key and algorithm operations

Run these commands on the owner-controlled operator host with the deployment's `DATA_DIR`, `SECRETS_DIR`, issuer and RP origins configured. Operator signing keys must not be mounted into issuer or verifier containers. No account session, password reset or compatibility-profile credential can authorise these operations.

```powershell
node scripts/key-ops.mjs prepare --action rotate --out rotation.json
node scripts/operator.mjs review --in rotation.json
# Review the exact operation and returned reviewedFileSha512.
node scripts/operator.mjs sign --in rotation.json --out rotation.jws --confirm-digest '<reviewedFileSha512>'
node scripts/key-ops.mjs apply --in rotation.jws
```

Review the exact displayed operation before signing. Preparation generates a fresh native ML-DSA-87 issuer key in `SECRETS_DIR/operator/staged/`, without changing the active signer. The approval expires after 120 seconds. Use new output filenames for subsequent preparations; the CLI refuses to overwrite an existing proposal file. Expired unused staged keys can be removed by the owner after confirming their operation was never applied.

The signed payload binds deployment, issuer, subject/purpose, profile, algorithm, action, old configuration digest/version, replacement key identifier/thumbprint where applicable, exact proposed public trust bundle/digest, nonce and time bounds. The issuer database stores the pending operation and atomically consumes it when applied. Unsigned, foreign-key, changed, expired, replayed and stale-configuration operations fail. The active replacement private key is checked against the approved public thumbprint.

Normal rotation increments the signed trust version, preserves historical public keys for unexpired credentials and installs the replacement active signing key. Running issuer processes must dynamically reload their key, or be restarted. The CLI explicitly reports this runtime dependency; it does not restart unrelated services.

To mark a particular historical key compromised:

```powershell
node scripts/key-ops.mjs prepare --action compromise-key --key-id 'https://your-issuer.example#issuer-1' --out compromise.json
node scripts/operator.mjs review --in compromise.json
# Review the exact operation and returned reviewedFileSha512.
node scripts/operator.mjs sign --in compromise.json --out compromise.jws --confirm-digest '<reviewedFileSha512>'
node scripts/key-ops.mjs apply --in compromise.jws
```

The trust bundle retains the public key with `compromised: true`; relying parties reject credentials/status signed by it even when mathematical signature validation still succeeds. If the active signing key is compromised, status and access fail closed until an independently approved replacement becomes active. An operational incident should rotate to a new key and mark the affected key compromised under separate reviewed proposals, then revoke/reissue affected subjects as needed. Do not treat compromise marking as proof that an attacker-controlled host has been cleaned.

To disable the strict algorithm without deleting subjects or key history:

```powershell
node scripts/key-ops.mjs prepare --action disable-algorithm --algorithm ML-DSA-87 --out disable.json
node scripts/operator.mjs review --in disable.json
# Review the exact operation and returned reviewedFileSha512.
node scripts/operator.mjs sign --in disable.json --out disable.jws --confirm-digest '<reviewedFileSha512>'
node scripts/key-ops.mjs apply --in disable.jws
```

This publishes a higher-version trust policy with no allowed strict signature algorithm. Verifiers reject it for strict access. Disabling the algorithm does not create a classical fallback. Issuance must independently enforce that same policy. Re-enabling or changing to another algorithm requires another explicitly implemented and signed migration; this narrow CLI does not provide it.

## Filesystem and crash boundary

The CLI holds a SQLite immediate transaction while publishing files using individual atomic renames. Rotation publishes authenticated trust accepting both old and new keys before swapping the active issuer signer. Trust and multiple key files are **not one crash-atomic transaction**. A crash can leave trust advanced with the old active key, or public metadata lagging the active key. After interruption, inspect the signed trust version, active key identifier/thumbprint and pending operation record before restarting or preparing a new proposal. Changed trust/configuration digests prevent silently replaying a stale operation. Preserve independently retained current trust checkpoints for restore rollback protection; the local database alone cannot detect an entire-host rollback.

Operator-key replacement is authorised only by a recovery key that was committed in advance: see [ANCHOR-RECOVERY.md](ANCHOR-RECOVERY.md) (`key-ops.mjs prepare --action commit-recovery-anchor`, then `scripts/recovery-anchor.mjs`). Without a committed recovery key the only remedies remain restoring the original operator key from its separately encrypted backup, or re-enrolment under a new trust package. Possession of a local account password is insufficient. Do not replace `anchor.json` manually and describe that as authenticated recovery.

## Executed checks

`node --test --test-concurrency=1 tests/key-ops.test.mjs` passed three tests: approved rotation with old/new signature checks; distinct compromise/algorithm-disable updates; rejection of unsigned, changed, foreign, expired, replayed and stale approvals; and staged private-key substitution. These are isolated real-crypto filesystem tests, not a claim of a completed deployment incident or independent audit. The relying-party security tests separately exercise rejection of compromised keys and trust rollback.

The shared signer validates exact enrollment and key-operation schemas separately. Rotation, compromise marking and algorithm disable remain distinct operator-approved changes; the reviewed-file digest is mandatory for all three. Re-run prepare/review with new filenames if the two-minute operation or current trust configuration changes.
