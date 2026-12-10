import {
  readFileSync,
  writeFileSync,
  readdirSync,
  mkdirSync,
  existsSync,
  renameSync,
  unlinkSync,
  lstatSync,
} from "node:fs";
import { resolve, join, sep, basename } from "node:path";
import {
  randomBytes,
  scryptSync,
  createCipheriv,
  createDecipheriv,
  createHash,
} from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { DatabaseSync, backup } from "node:sqlite";
import { config } from "../src/config.mjs";
import { fileURLToPath } from "node:url";
import {
  sign,
  verify,
  hash,
  now,
  publicOnly,
  thumbprint,
  random,
} from "../src/crypto.mjs";

const HEAD_FILE = "backup-head.json",
  LOCK_FILE = "backup-head.lock",
  MAX_PUBLIC_FILE = 1024 * 1024,
  RESTORE_LIMIT = 256 * 1024 * 1024;
const sha512 = (bytes) => createHash("sha512").update(bytes).digest("hex");
const readJson = (path) => {
  const text = readFileSync(path, "utf8");
  try {
    return JSON.parse(text);
  } catch {
    // Never echo file content: a mistakenly supplied secret must not reach stderr.
    throw new Error("Not valid JSON: " + basename(path));
  }
};
const readToken = (path) => readFileSync(path, "utf8").trim();
const safeInt = (v, min) => Number.isSafeInteger(v) && v >= min;
const digestText = (v) => typeof v === "string" && /^[A-Za-z0-9_-]{43}$/.test(v);

const collect = (root, base = "") =>
  readdirSync(join(root, base), { withFileTypes: true }).flatMap((e) => {
    const name = join(base, e.name);
    if (e.isSymbolicLink()) throw new Error("Backup refuses symlinks");
    return e.isDirectory()
      ? collect(root, name)
      : [
          {
            path: name.split(sep).join("/"),
            data: readFileSync(join(root, name)).toString("base64"),
          },
        ];
  });

/** Sequence of a verified checkpoint. Version 1 checkpoints predate sequencing and count as 0. */
const sequenceOf = (payload) =>
  payload.checkpointVersion === 2 ? payload.sequence : 0;

/** Verifies the PQ signature and the exact supported checkpoint schema. Returns payload plus derived identity. */
export async function verifyCheckpoint(token, anchor) {
  // Exact unpadded compact form only, so the digest of a checkpoint has one encoding.
  if (
    typeof token !== "string" ||
    !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)
  )
    throw new Error("Invalid checkpoint encoding");
  const key = publicOnly(anchor);
  const payload = await verify(token, key, { typ: "backup-checkpoint+jwt" });
  if (
    typeof payload.deploymentId !== "string" ||
    payload.iss !== payload.deploymentId ||
    !digestText(payload.backupDigest) ||
    !digestText(payload.trustDigest)
  )
    throw new Error("Checkpoint binding is invalid");
  if (payload.checkpointVersion !== undefined) {
    if (
      payload.checkpointVersion !== 2 ||
      !safeInt(payload.sequence, 1) ||
      !safeInt(payload.trustVersion, 1) ||
      !(
        payload.previousCheckpointDigest === null ||
        digestText(payload.previousCheckpointDigest)
      )
    )
      throw new Error("Unsupported checkpoint version or sequence fields");
  }
  return {
    payload,
    sequence: sequenceOf(payload),
    checkpointDigest: hash(token),
    anchorThumbprint: await thumbprint(key),
  };
}

/** Small public record the owner retains independently of the backup and of this host. */
export const headRecord = (checked, token, backupBytes) => ({
  headVersion: 1,
  deploymentId: checked.payload.deploymentId,
  sequence: checked.sequence,
  checkpointDigest: checked.checkpointDigest,
  checkpointSha512: sha512(Buffer.from(token)),
  ...(backupBytes ? { backupSha512: sha512(backupBytes) } : {}),
  trustVersion: checked.payload.trustVersion ?? null,
  anchorThumbprint: checked.anchorThumbprint,
  checkpointIssuedAt: checked.payload.iat,
});

const validHead = (head) => {
  if (
    !head ||
    typeof head !== "object" ||
    head.headVersion !== 1 ||
    typeof head.deploymentId !== "string" ||
    !safeInt(head.sequence, 0) ||
    !digestText(head.checkpointDigest) ||
    !digestText(head.anchorThumbprint)
  )
    throw new Error("Retained head record is invalid");
  return head;
};

/**
 * A floor only has value when it was retained independently of the backup being checked.
 * `applied` is false unless such a floor was really enforced; absence is never success.
 * `anchorAuthenticated` is set by callers whose anchor is bound by something other than the
 * supplied anchor file itself (restore: the secret-encrypted archive's own trust and anchor).
 */
export function enforceFloor(
  checked,
  { head, minSequence, expectCheckpointDigest, expectAnchorFingerprint } = {},
  { anchorAuthenticated = false } = {},
) {
  let applied = false,
    chainContinuity = "not-checked";
  if (expectAnchorFingerprint !== undefined) {
    if (expectAnchorFingerprint !== checked.anchorThumbprint)
      throw new Error(
        "Anchor differs from the independently supplied fingerprint",
      );
    anchorAuthenticated = true;
  }
  if (head !== undefined) {
    validHead(head);
    if (head.deploymentId !== checked.payload.deploymentId)
      throw new Error("Retained head belongs to a different deployment");
    if (head.anchorThumbprint !== checked.anchorThumbprint)
      throw new Error("Retained head names a different owner anchor");
    if (checked.sequence < head.sequence)
      throw new Error(
        "Rollback rejected: checkpoint sequence " +
          checked.sequence +
          " is older than the independently retained head " +
          head.sequence,
      );
    if (
      checked.sequence === head.sequence &&
      checked.checkpointDigest !== head.checkpointDigest
    )
      throw new Error(
        "Fork rejected: a different checkpoint exists at the retained head sequence",
      );
    if (
      checked.sequence === head.sequence + 1 &&
      checked.payload.previousCheckpointDigest !== head.checkpointDigest
    )
      throw new Error(
        "Fork rejected: the next checkpoint does not descend from the retained head",
      );
    if (
      safeInt(head.trustVersion, 1) &&
      safeInt(checked.payload.trustVersion, 1) &&
      checked.payload.trustVersion < head.trustVersion
    )
      throw new Error(
        "Rollback rejected: checkpoint trust version is older than the retained head",
      );
    // Beyond the direct successor, descent from the kept head cannot be shown without the
    // intermediate checkpoints. Say so instead of implying a verified chain.
    chainContinuity =
      checked.sequence === head.sequence
        ? "exact-head"
        : checked.sequence === head.sequence + 1
          ? "direct-successor"
          : "unverified-gap";
    anchorAuthenticated = true;
    applied = true;
  }
  if (minSequence !== undefined) {
    if (!safeInt(minSequence, 1))
      throw new Error("Minimum sequence must be a positive integer");
    if (checked.sequence < minSequence)
      throw new Error(
        "Rollback rejected: checkpoint sequence " +
          checked.sequence +
          " is below the required minimum " +
          minSequence,
      );
    // A bare number says nothing if the anchor that signed the sequence is itself unpinned.
    if (anchorAuthenticated) applied = true;
  }
  if (expectCheckpointDigest !== undefined) {
    if (expectCheckpointDigest !== checked.checkpointDigest)
      throw new Error("Checkpoint differs from the expected exact digest");
    chainContinuity = "exact-head";
    applied = true;
  }
  return { applied, chainContinuity };
}

const atomicReplace = (path, text) => {
  const temporary = path + "." + random() + ".tmp";
  writeFileSync(temporary, text, { mode: 0o600, flag: "wx" });
  renameSync(temporary, path);
};

export async function createBackup(
  c,
  out,
  password,
  { previousCheckpoint } = {},
) {
  if (password.length < 24)
    throw new Error(
      "Backup secret must contain at least 24 characters; use a generated high entropy secret retained separately",
    );
  const deployment = readJson(join(c.data, "deployment.json"));
  const anchor = publicOnly(readJson(join(c.data, "anchor.json")));
  const operator = readJson(join(c.secrets, "operator", "key.json"));
  if ((await thumbprint(operator.publicKey)) !== (await thumbprint(anchor)))
    throw new Error("Local operator key differs from the pinned trust anchor");
  const trustToken = readFileSync(join(c.data, "trust.jws"), "utf8");
  const trust = await verify(trustToken, anchor, {
    typ: "trust-bundle+jwt",
    issuer: deployment.id,
  });
  const lock = join(c.data, LOCK_FILE);
  try {
    writeFileSync(lock, String(process.pid), { mode: 0o600, flag: "wx" });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    throw new Error(
      "Another backup holds " +
        LOCK_FILE +
        ", or an earlier one was interrupted. Inspect the latest checkpoint and head before removing the lock",
    );
  }
  try {
    // The local head is rolled back together with this host. An independently retained
    // previous checkpoint, when supplied, overrides an older local head and exposes forks.
    let predecessor = null;
    const headPath = join(c.data, HEAD_FILE);
    if (existsSync(headPath)) {
      predecessor = validHead(readJson(headPath));
      if (
        predecessor.deploymentId !== deployment.id ||
        predecessor.anchorThumbprint !== (await thumbprint(anchor))
      )
        throw new Error("Local backup head belongs to different authority");
    }
    if (previousCheckpoint !== undefined) {
      const retained = await verifyCheckpoint(previousCheckpoint, anchor);
      if (retained.payload.deploymentId !== deployment.id)
        throw new Error("Previous checkpoint is for a different deployment");
      if (!predecessor || predecessor.sequence < retained.sequence)
        predecessor = headRecord(retained, previousCheckpoint);
      else if (
        predecessor.sequence === retained.sequence &&
        predecessor.checkpointDigest !== retained.checkpointDigest
      )
        throw new Error(
          "Fork detected: local head and independently retained checkpoint differ at the same sequence",
        );
    }
    const files = [];
    const sources = [{ root: c.data, prefix: "data/" }];
    if (
      c.verifierData &&
      resolve(c.verifierData) !== resolve(c.data) &&
      existsSync(c.verifierData)
    )
      sources.push({ root: c.verifierData, prefix: "verifier/" });
    for (const source of sources)
      for (const item of collect(source.root)) {
        if (/\.(sqlite-wal|sqlite-shm)$/.test(item.path)) continue;
        if (item.path === LOCK_FILE || /\.tmp$/.test(item.path)) continue;
        if (item.path.endsWith(".sqlite")) {
          const database = new DatabaseSync(join(source.root, item.path));
          const snapshot = join(
            source.root,
            item.path + ".snapshot-" + crypto.randomUUID(),
          );
          try {
            await backup(database, snapshot);
            files.push({
              path: source.prefix + item.path,
              data: readFileSync(snapshot).toString("base64"),
            });
          } finally {
            database.close();
            if (existsSync(snapshot)) unlinkSync(snapshot);
          }
        } else if (!item.path.includes(".snapshot-"))
          files.push({ ...item, path: source.prefix + item.path });
      }
    files.push(
      ...collect(c.secrets)
        .filter((x) => x.path !== "recovery-secret.txt")
        .map((x) => ({ ...x, path: "secrets/" + x.path })),
    );
    const plain = Buffer.from(JSON.stringify({ version: 1, files }));
    if (plain.length > RESTORE_LIMIT)
      throw new Error("Backup exceeds the size restore is able to accept");
    const salt = randomBytes(32),
      iv = randomBytes(12),
      key = scryptSync(password, salt, 32, {
        N: 131072,
        r: 8,
        p: 1,
        maxmem: 256 * 1024 * 1024,
      });
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from("did.org.nz-backup-v1"));
    const encrypted = Buffer.concat([
      cipher.update(gzipSync(plain)),
      cipher.final(),
    ]);
    const envelope = Buffer.from(
      JSON.stringify({
        version: 1,
        kdf: "scrypt-N131072-r8-p1",
        salt: salt.toString("base64"),
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        ciphertext: encrypted.toString("base64"),
      }),
    );
    for (const path of [out, out + ".checkpoint.jws", out + ".head.json"])
      if (existsSync(path))
        throw new Error("Refusing to overwrite existing " + basename(path));
    const time = now();
    const checkpoint = {
      iss: deployment.id,
      iat: time,
      exp: time + 10 * 365 * 86400,
      deploymentId: deployment.id,
      backupDigest: hash(envelope),
      trustDigest: hash(trustToken),
      createdAt: new Date().toISOString(),
      checkpointVersion: 2,
      sequence: (predecessor?.sequence ?? 0) + 1,
      previousCheckpointDigest: predecessor?.checkpointDigest ?? null,
      trustVersion: trust.version,
    };
    // Sign and self-verify before anything is written, so a failure leaves no orphan output.
    const token = await sign(checkpoint, operator.privateKey, {
      typ: "backup-checkpoint+jwt",
    });
    const head = headRecord(
      await verifyCheckpoint(token, anchor),
      token,
      envelope,
    );
    writeFileSync(out, envelope, { mode: 0o600, flag: "wx" });
    try {
      // Advance the local head before publishing the checkpoint: an interruption then leaves a
      // sequence gap, never two different checkpoints carrying the same sequence.
      atomicReplace(headPath, JSON.stringify(head));
    } catch (error) {
      unlinkSync(out);
      throw error;
    }
    writeFileSync(out + ".checkpoint.jws", token, { mode: 0o600, flag: "wx" });
    writeFileSync(out + ".head.json", JSON.stringify(head, null, 2), {
      mode: 0o600,
      flag: "wx",
    });
    return { ...checkpoint, head };
  } finally {
    unlinkSync(lock);
  }
}

/** Authenticates a retained backup/checkpoint pair without the decryption secret. */
export async function verifyRetained(input, checkpoint, anchor, floor = {}) {
  const token = readToken(checkpoint);
  const checked = await verifyCheckpoint(token, readJson(anchor));
  const enforced = enforceFloor(checked, floor);
  const bytes = readFileSync(input);
  if (hash(bytes) !== checked.payload.backupDigest)
    throw new Error("Backup differs from independently retained checkpoint");
  return {
    head: headRecord(checked, token, bytes),
    rollbackFloorApplied: enforced.applied,
    chainContinuity: enforced.chainContinuity,
    anchorIndependentlyConfirmed:
      floor.expectAnchorFingerprint !== undefined || floor.head !== undefined,
  };
}

export async function restoreBackup(
  input,
  password,
  checkpoint,
  anchor,
  data,
  secrets,
  floor = {},
) {
  const token = readToken(checkpoint);
  const anchorKey = publicOnly(readJson(anchor));
  const checked = await verifyCheckpoint(token, anchorKey);
  const checkpointPayload = checked.payload;
  // The archive below is encrypted under the separate secret and must itself carry trust signed
  // by this anchor and this anchor's key, so a substituted anchor file cannot reach a write.
  const enforced = enforceFloor(checked, floor, { anchorAuthenticated: true });
  // One read only: the bytes that were authenticated are the bytes that are decrypted.
  const inputBytes = readFileSync(input);
  if (hash(inputBytes) !== checkpointPayload.backupDigest)
    throw new Error("Backup differs from independently retained checkpoint");
  for (const p of [data, secrets])
    if (existsSync(p) && readdirSync(p).length)
      throw new Error(
        "Restore target must be absent or empty; refusing overwrite",
      );
  const e = JSON.parse(inputBytes.toString("utf8"));
  if (e.version !== 1 || e.kdf !== "scrypt-N131072-r8-p1")
    throw new Error("Unsupported encrypted backup");
  const key = scryptSync(password, Buffer.from(e.salt, "base64"), 32, {
      N: 131072,
      r: 8,
      p: 1,
      maxmem: 256 * 1024 * 1024,
    }),
    decipher = createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(e.iv, "base64"),
    );
  decipher.setAAD(Buffer.from("did.org.nz-backup-v1"));
  decipher.setAuthTag(Buffer.from(e.tag, "base64"));
  const archive = JSON.parse(
    gunzipSync(
      Buffer.concat([
        decipher.update(Buffer.from(e.ciphertext, "base64")),
        decipher.final(),
      ]),
      { maxOutputLength: RESTORE_LIMIT },
    ),
  );
  if (archive.version !== 1 || !Array.isArray(archive.files))
    throw new Error("Invalid archive");
  // Validate every path and all authority bindings in memory before writing any plaintext.
  const planned = new Map();
  for (const f of archive.files) {
    if (
      typeof f?.path !== "string" ||
      typeof f.data !== "string" ||
      !/^(data|secrets|verifier)\//.test(f.path) ||
      f.path.includes("..") ||
      f.path.includes("\\") ||
      f.path.includes(":")
    )
      throw new Error("Unsafe archive path");
    const [kind, ...parts] = f.path.split("/");
    const base = resolve(
        kind === "data"
          ? data
          : kind === "verifier"
            ? join(data, "verifier-state")
            : secrets,
      ),
      dest = resolve(base, ...parts);
    if (!dest.startsWith(base + sep))
      throw new Error("Archive escape rejected");
    if (planned.has(dest)) throw new Error("Duplicate archive path");
    planned.set(dest, { path: f.path, bytes: Buffer.from(f.data, "base64") });
  }
  const member = (path) => {
    for (const v of planned.values()) if (v.path === path) return v.bytes;
    throw new Error("Archive lacks required " + path);
  };
  const trustToken = member("data/trust.jws").toString("utf8");
  if (hash(trustToken) !== checkpointPayload.trustDigest)
    throw new Error("Restored trust checkpoint mismatch");
  const trust = await verify(trustToken, anchorKey, {
    typ: "trust-bundle+jwt",
    issuer: checkpointPayload.deploymentId,
  });
  if (
    checkpointPayload.checkpointVersion === 2 &&
    trust.version !== checkpointPayload.trustVersion
  )
    throw new Error("Restored trust version differs from checkpoint");
  if (
    JSON.parse(member("data/deployment.json").toString("utf8")).id !==
    checkpointPayload.deploymentId
  )
    throw new Error("Archive deployment differs from checkpoint");
  if (
    (await thumbprint(
      JSON.parse(member("data/anchor.json").toString("utf8")),
    )) !== checked.anchorThumbprint
  )
    throw new Error("Archive carries a different owner anchor");
  // The archive holds the head that preceded its own checkpoint. Substitute this checkpoint's
  // head in the plan itself, so even an interrupted restore cannot leave the older head behind.
  if (checkpointPayload.checkpointVersion === 2)
    planned.set(resolve(data, HEAD_FILE), {
      path: "data/" + HEAD_FILE,
      bytes: Buffer.from(
        JSON.stringify(headRecord(checked, token, inputBytes)),
      ),
    });
  for (const [dest, { bytes }] of planned) {
    mkdirSync(resolve(dest, ".."), { recursive: true });
    writeFileSync(dest, bytes, { mode: 0o600, flag: "wx" });
  }
  return {
    ...checkpointPayload,
    rollbackFloorApplied: enforced.applied,
    chainContinuity: enforced.chainContinuity,
    anchorThumbprint: checked.anchorThumbprint,
  };
}

const README = (m) => `did.org.nz recovery retention package
=====================================

Deployment ${m.deploymentId}
Checkpoint sequence ${m.sequence}, trust version ${m.trustVersion ?? "not recorded (version 1 checkpoint)"}
Owner anchor fingerprint ${m.anchorThumbprint}

This directory is intended for owner-controlled storage OUTSIDE the deployment
host and hosting account. It contains only:
  - the AES-256-GCM encrypted server backup,
  - its ML-DSA-87 signed checkpoint,
  - the public head record and public owner anchor,
  - optionally a source bundle.

It deliberately does NOT contain, and must never be stored together with:
  - the recovery decryption secret,
  - any phone holder key (those never leave the phone; phone loss means
    revoke, fresh key and exact operator-approved reissue).

Keep separately from this package AND from each other:
  1. the recovery decryption secret,
  2. the owner anchor fingerprint above (paper is fine),
  3. the newest HEAD record (sequence + checkpointDigest). Replace it every
     time a newer package is retained. It is what detects an old backup being
     presented as current.

Check a copy after transport (no secret needed):
  node scripts/backup.mjs verify-package --dir <this directory> \\
    --anchor-fingerprint <independently kept fingerprint> [--head <kept head.json>]

Restore into clean empty directories:
  node scripts/backup.mjs restore --in <backup> --checkpoint <checkpoint> \\
    --anchor <anchor.json> --anchor-fingerprint <independently kept fingerprint> \\
    --head <independently kept newest head.json> --password-file <secret> \\
    --data-target <new dir> --secrets-target <new dir>

Limits: the manifest and source bundle are integrity-checked by hash only; their
authenticity rests on the independently kept fingerprint/head. A checkpoint
newer than your kept head is accepted, so a compromised owner anchor is outside
what this package can detect.
`;

/** Assembles an allowlisted directory for the owner to carry to independent storage. Nothing is uploaded. */
export async function createPackage(
  { input, checkpoint, anchor, sourceBundle },
  outDir,
) {
  const verified = await verifyRetained(input, checkpoint, anchor);
  if (existsSync(outDir))
    throw new Error("Package directory already exists; refusing overwrite");
  const members = [
    { role: "encrypted-backup", from: input, name: basename(input) },
    { role: "checkpoint", from: checkpoint, name: basename(checkpoint) },
  ];
  if (sourceBundle)
    members.push({
      role: "source-bundle",
      from: sourceBundle,
      name: basename(sourceBundle),
    });
  const names = new Set([
    "MANIFEST.json",
    "README-RESTORE.txt",
    "HEAD.json",
    "owner-anchor.json",
  ]);
  const taken = new Set([...names].map((n) => n.toLowerCase()));
  for (const m of members) {
    if (m.name.startsWith(".") || taken.has(m.name.toLowerCase()))
      throw new Error("Package member name is reserved, hidden or duplicated");
    taken.add(m.name.toLowerCase());
    if (!lstatSync(m.from).isFile())
      throw new Error("Package members must be regular files");
  }
  // The anchor member is re-serialised public-only so a private key file can never be packaged by mistake.
  const anchorPublic = Buffer.from(
    JSON.stringify(publicOnly(readJson(anchor))),
  );
  if (anchorPublic.length > MAX_PUBLIC_FILE) throw new Error("Anchor too large");
  mkdirSync(outDir, { recursive: true });
  const files = [];
  const put = (role, name, bytes) => {
    writeFileSync(join(outDir, name), bytes, { mode: 0o600, flag: "wx" });
    files.push({ role, name, bytes: bytes.length, sha512: sha512(bytes) });
  };
  for (const m of members) put(m.role, m.name, readFileSync(m.from));
  put("owner-anchor-public", "owner-anchor.json", anchorPublic);
  put("head", "HEAD.json", Buffer.from(JSON.stringify(verified.head, null, 2)));
  const manifest = {
    packageVersion: 1,
    createdAt: new Date().toISOString(),
    ...verified.head,
    excludedByDesign: ["recovery decryption secret", "phone holder key"],
    unauthenticatedMembers: sourceBundle
      ? ["MANIFEST.json", basename(sourceBundle)]
      : ["MANIFEST.json"],
    files,
  };
  put("readme", "README-RESTORE.txt", Buffer.from(README(verified.head)));
  writeFileSync(
    join(outDir, "MANIFEST.json"),
    JSON.stringify(manifest, null, 2),
    { mode: 0o600, flag: "wx" },
  );
  return manifest;
}

/** Re-verifies a transported copy. The anchor fingerprint must come from outside the package. */
export async function verifyPackage(dir, floor = {}) {
  if (floor.expectAnchorFingerprint === undefined)
    throw new Error(
      "verify-package requires an independently kept --anchor-fingerprint; the anchor inside the package cannot vouch for itself",
    );
  const manifest = readJson(join(dir, "MANIFEST.json"));
  if (manifest.packageVersion !== 1 || !Array.isArray(manifest.files))
    throw new Error("Unsupported package manifest");
  const present = readdirSync(dir, { withFileTypes: true });
  const expected = new Set(["manifest.json"]);
  const roles = new Set([
    "encrypted-backup",
    "checkpoint",
    "owner-anchor-public",
    "head",
    "readme",
    "source-bundle",
  ]);
  const byRole = {};
  for (const f of manifest.files) {
    if (
      typeof f?.name !== "string" ||
      f.name !== basename(f.name) ||
      f.name.startsWith(".") ||
      expected.has(f.name.toLowerCase())
    )
      throw new Error("Unsafe or duplicate manifest entry");
    // The manifest is not signed: it may only name the fixed roles, once each.
    if (!roles.has(f.role) || byRole[f.role])
      throw new Error("Unknown or repeated package role");
    expected.add(f.name.toLowerCase());
    const bytes = readFileSync(join(dir, f.name));
    if (bytes.length !== f.bytes || sha512(bytes) !== f.sha512)
      throw new Error("Package member differs from manifest: " + f.name);
    byRole[f.role] = join(dir, f.name);
  }
  for (const e of present)
    if (!e.isFile() || !expected.has(e.name.toLowerCase()))
      throw new Error("Unexpected package content: " + e.name);
  for (const role of [
    "encrypted-backup",
    "checkpoint",
    "owner-anchor-public",
    "head",
    "readme",
  ])
    if (!byRole[role]) throw new Error("Package lacks " + role);
  const verified = await verifyRetained(
    byRole["encrypted-backup"],
    byRole.checkpoint,
    byRole["owner-anchor-public"],
    floor,
  );
  // Everything a reader might rely on is re-derived from the signed checkpoint and compared.
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  if (!same(readJson(byRole.head), verified.head))
    throw new Error("Packaged head differs from the signed checkpoint");
  if (readFileSync(byRole.readme, "utf8") !== README(verified.head))
    throw new Error("Packaged restore notes differ from the expected text");
  for (const k of Object.keys(verified.head))
    if (!same(manifest[k], verified.head[k]))
      throw new Error("Manifest summary differs from signed checkpoint");
  return {
    ...verified,
    members: manifest.files.length,
    unauthenticatedMembers: [
      "MANIFEST.json",
      ...(byRole["source-bundle"] ? [basename(byRole["source-bundle"])] : []),
    ],
  };
}

async function main() {
  const [action, ...args] = process.argv.slice(2),
    flags = Object.create(null);
  const floorFlags = [
    "anchor-fingerprint",
    "head",
    "min-sequence",
    "expect-checkpoint-digest",
  ];
  const allowed = {
    create: ["out", "password-file", "previous-checkpoint"],
    restore: [
      "in",
      "password-file",
      "checkpoint",
      "anchor",
      "data-target",
      "secrets-target",
      "no-independent-head",
      ...floorFlags,
    ],
    verify: ["in", "checkpoint", "anchor", ...floorFlags],
    head: ["in", "checkpoint", "anchor", "out", "anchor-fingerprint"],
    package: ["in", "checkpoint", "anchor", "out-dir", "source-bundle"],
    "verify-package": ["dir", ...floorFlags],
  };
  if (!Object.hasOwn(allowed, action ?? ""))
    throw new Error(
      "Commands: create, restore, verify, head, package, verify-package",
    );
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i]?.startsWith("--") ? args[i].slice(2) : null;
    if (name === null || args[i + 1] === undefined)
      throw new Error("Flags require --name value pairs");
    // A mistyped safety flag must stop the command, not be ignored.
    if (!allowed[action].includes(name) || name in flags)
      throw new Error("Unknown or repeated flag for " + action + ": --" + name);
    flags[name] = args[i + 1];
  }
  const need = (names, usage) => {
    for (const n of names) if (!flags[n]) throw new Error(usage);
  };
  const password = () => readFileSync(flags["password-file"], "utf8").trim();
  const floor = () => {
    const f = {};
    if (flags["anchor-fingerprint"])
      f.expectAnchorFingerprint = flags["anchor-fingerprint"].trim();
    if (flags.head) f.head = readJson(flags.head);
    if (flags["min-sequence"] !== undefined) {
      if (!/^[1-9][0-9]{0,14}$/.test(flags["min-sequence"]))
        throw new Error("--min-sequence must be a positive integer");
      f.minSequence = Number(flags["min-sequence"]);
    }
    if (flags["expect-checkpoint-digest"])
      f.expectCheckpointDigest = flags["expect-checkpoint-digest"];
    return f;
  };
  const report = (v) => console.log(JSON.stringify(v, null, 2));
  if (action === "create") {
    need(
      ["out", "password-file"],
      "create --out file --password-file separate-secret [--previous-checkpoint independently-retained.checkpoint.jws]",
    );
    const made = await createBackup(config(), flags.out, password(), {
      previousCheckpoint: flags["previous-checkpoint"]
        ? readToken(flags["previous-checkpoint"])
        : undefined,
    });
    report(made.head);
    console.log(
      "Encrypted backup, signed checkpoint and head record created. Retain the backup and checkpoint OFF HOST; keep the secret, anchor fingerprint and newest head record separately. This host-only copy does not complete disaster recovery.",
    );
  } else if (action === "restore") {
    need(
      [
        "in",
        "password-file",
        "checkpoint",
        "anchor",
        "data-target",
        "secrets-target",
      ],
      "restore --in file --password-file secret --checkpoint latest.jws --anchor trusted-anchor.json --data-target new-directory --secrets-target new-directory (--head kept-head.json | --min-sequence N | --expect-checkpoint-digest D | --no-independent-head acknowledged) [--anchor-fingerprint F]",
    );
    const f = floor();
    const floored =
      f.head !== undefined ||
      f.minSequence !== undefined ||
      f.expectCheckpointDigest !== undefined;
    if (!floored && flags["no-independent-head"] !== "acknowledged")
      throw new Error(
        "Restore needs an independently retained floor (--head, --min-sequence or --expect-checkpoint-digest). Without one an old backup with its old checkpoint cannot be told from the current state; pass --no-independent-head acknowledged only to accept that explicitly.",
      );
    const restored = await restoreBackup(
      flags.in,
      password(),
      flags.checkpoint,
      flags.anchor,
      resolve(flags["data-target"]),
      resolve(flags["secrets-target"]),
      f,
    );
    report({
      sequence: sequenceOf(restored),
      trustVersion: restored.trustVersion ?? null,
      anchorThumbprint: restored.anchorThumbprint,
      rollbackFloorApplied: restored.rollbackFloorApplied,
      chainContinuity: restored.chainContinuity,
      anchorIndependentlyConfirmed:
        f.expectAnchorFingerprint !== undefined || f.head !== undefined,
    });
    console.log(
      restored.rollbackFloorApplied
        ? "Restored the checkpointed backup into clean targets at or above the independently retained floor."
        : "WARNING: restored WITHOUT an independent rollback floor. Revocations or trust changes made after this backup are not represented and their absence was not detectable.",
    );
  } else if (action === "verify") {
    need(
      ["in", "checkpoint", "anchor"],
      "verify --in file --checkpoint file.checkpoint.jws --anchor anchor.json [--anchor-fingerprint F] [--head kept-head.json] [--min-sequence N]",
    );
    report(
      await verifyRetained(flags.in, flags.checkpoint, flags.anchor, floor()),
    );
  } else if (action === "head") {
    need(
      ["checkpoint", "anchor", "out"],
      "head --checkpoint file.checkpoint.jws --anchor anchor.json --out head.json [--in backup] [--anchor-fingerprint F]",
    );
    const token = readToken(flags.checkpoint);
    const checked = await verifyCheckpoint(token, readJson(flags.anchor));
    enforceFloor(checked, floor());
    const bytes = flags.in ? readFileSync(flags.in) : undefined;
    if (bytes && hash(bytes) !== checked.payload.backupDigest)
      throw new Error("Backup differs from checkpoint");
    const head = headRecord(checked, token, bytes);
    writeFileSync(flags.out, JSON.stringify(head, null, 2), {
      mode: 0o600,
      flag: "wx",
    });
    report(head);
  } else if (action === "package") {
    need(
      ["in", "checkpoint", "anchor", "out-dir"],
      "package --in backup --checkpoint file.checkpoint.jws --anchor anchor.json --out-dir new-directory [--source-bundle source.zip]",
    );
    report(
      await createPackage(
        {
          input: flags.in,
          checkpoint: flags.checkpoint,
          anchor: flags.anchor,
          sourceBundle: flags["source-bundle"],
        },
        resolve(flags["out-dir"]),
      ),
    );
    console.log(
      "Package assembled locally. Nothing was uploaded. Copy it to owner-controlled storage outside this host, then run verify-package against that copy.",
    );
  } else if (action === "verify-package") {
    need(
      ["dir", "anchor-fingerprint"],
      "verify-package --dir directory --anchor-fingerprint independently-kept-fingerprint [--head kept-head.json] [--min-sequence N]",
    );
    report(await verifyPackage(resolve(flags.dir), floor()));
  }
}
if (
  process.argv[1] &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))
)
  main().catch((e) => {
    console.error(e.message);
    process.exitCode = 1;
  });
