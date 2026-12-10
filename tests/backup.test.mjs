import test from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  rmSync,
  readFileSync,
  writeFileSync,
  existsSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setup } from "../src/setup.mjs";
import { Store } from "../src/store.mjs";
import { random, hash, verify } from "../src/crypto.mjs";
import { createBackup, restoreBackup } from "../scripts/backup.mjs";
test("authenticated encrypted backup restores exact issuer continuity and revocations with independent checkpoint", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "did-backup-"));
  t.after(() => {
    assert(resolve(root).startsWith(resolve(tmpdir())));
    rmSync(root, { recursive: true, force: true });
  });
  const c = {
    data: join(root, "data"),
    secrets: join(root, "keys"),
    issuer: "https://issuer.test",
    rp: "https://rp.test",
    wallet: "https://wallet.test",
  };
  await setup(c);
  const db = new Store(join(c.data, "issuer.sqlite"));
  db.put("credential", "revoked-test", {
    id: "revoked-test",
    revoked: true,
    subject: "synthetic",
  });
  db.close();
  const path = join(root, "recovery.enc.json"),
    secret = random() + random();
  await createBackup(c, path, secret);
  const target = join(root, "restore"),
    keyTarget = join(root, "restore-keys");
  await restoreBackup(
    path,
    secret,
    path + ".checkpoint.jws",
    join(c.data, "anchor.json"),
    target,
    keyTarget,
  );
  assert.equal(
    readFileSync(join(c.data, "trust.jws"), "utf8"),
    readFileSync(join(target, "trust.jws"), "utf8"),
  );
  assert.equal(
    readFileSync(join(c.secrets, "issuer", "key.json"), "utf8"),
    readFileSync(join(keyTarget, "issuer", "key.json"), "utf8"),
  );
  const restored = new Store(join(target, "issuer.sqlite"));
  assert.equal(restored.get("credential", "revoked-test").revoked, true);
  restored.close();
  await assert.rejects(
    restoreBackup(
      path,
      "wrong secret",
      path + ".checkpoint.jws",
      join(c.data, "anchor.json"),
      join(root, "wrong"),
      join(root, "wrongkeys"),
    ),
  );
  assert(!existsSync(join(root, "wrong")));
  const tampered = JSON.parse(readFileSync(path));
  tampered.ciphertext = tampered.ciphertext.slice(0, -4) + "AAAA";
  writeFileSync(join(root, "tampered"), JSON.stringify(tampered));
  await assert.rejects(
    restoreBackup(
      join(root, "tampered"),
      secret,
      path + ".checkpoint.jws",
      join(c.data, "anchor.json"),
      join(root, "bad"),
      join(root, "badkeys"),
    ),
  );
  await assert.rejects(
    restoreBackup(
      path,
      secret,
      path + ".checkpoint.jws",
      join(c.data, "anchor.json"),
      target,
      keyTarget,
    ),
  );
});

import { spawnSync } from "node:child_process";
import { readdirSync, mkdirSync, unlinkSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { keypair, sign, thumbprint, now } from "../src/crypto.mjs";
import {
  createPackage,
  verifyPackage,
  verifyRetained,
  verifyCheckpoint,
} from "../scripts/backup.mjs";

const fixture = async (t, label) => {
  const root = mkdtempSync(join(tmpdir(), "did-" + label + "-"));
  t.after(() => {
    assert(resolve(root).startsWith(resolve(tmpdir())));
    rmSync(root, { recursive: true, force: true });
  });
  const c = {
    data: join(root, "data"),
    secrets: join(root, "keys"),
    issuer: "https://issuer.test",
    rp: "https://rp.test",
    wallet: "https://wallet.test",
  };
  await setup(c);
  const anchor = join(c.data, "anchor.json");
  return {
    root,
    c,
    anchor,
    secret: random() + random(),
    fingerprint: await thumbprint(JSON.parse(readFileSync(anchor))),
    revoke(id) {
      const db = new Store(join(c.data, "issuer.sqlite"));
      db.put("credential", id, { id, revoked: true, subject: "synthetic" });
      db.close();
    },
  };
};
const readHead = (path) => JSON.parse(readFileSync(path + ".head.json"));

test("sequenced checkpoints reject an authentic older backup and a forked history against an independently retained head", async (t) => {
  const f = await fixture(t, "rollback");
  const first = join(f.root, "one.enc.json"),
    second = join(f.root, "two.enc.json");
  const a = await createBackup(f.c, first, f.secret);
  // Keep a copy of the host head as it was after the first backup, to simulate whole-host rollback later.
  const oldLocalHead = readFileSync(join(f.c.data, "backup-head.json"));
  f.revoke("revoked-after-first");
  const b = await createBackup(f.c, second, f.secret);
  assert.equal(a.sequence, 1);
  assert.equal(a.previousCheckpointDigest, null);
  assert.equal(b.sequence, 2);
  assert.equal(b.previousCheckpointDigest, a.head.checkpointDigest);
  assert.equal(b.trustVersion, 1);
  const retained = readHead(second);
  assert.deepEqual(retained, b.head);
  assert.equal(retained.anchorThumbprint, f.fingerprint);
  assert.deepEqual(
    JSON.parse(readFileSync(join(f.c.data, "backup-head.json"))),
    b.head,
  );

  // The older pair is entirely authentic. Only the independent head exposes it.
  const stale = (floor, name) =>
    restoreBackup(
      first,
      f.secret,
      first + ".checkpoint.jws",
      f.anchor,
      join(f.root, name),
      join(f.root, name + "-keys"),
      floor,
    );
  await assert.rejects(stale({ head: retained }, "r1"), /Rollback rejected/);
  await assert.rejects(stale({ minSequence: 2 }, "r2"), /Rollback rejected/);
  await assert.rejects(
    stale({ expectCheckpointDigest: retained.checkpointDigest }, "r3"),
    /expected exact digest/,
  );
  await assert.rejects(
    verifyRetained(first, first + ".checkpoint.jws", f.anchor, {
      head: retained,
    }),
    /Rollback rejected/,
  );
  for (const n of ["r1", "r2", "r3"]) assert(!existsSync(join(f.root, n)));
  const unfloored = await stale({}, "r4");
  assert.equal(unfloored.rollbackFloorApplied, false);
  const staleDb = new Store(join(f.root, "r4", "issuer.sqlite"));
  assert.equal(staleDb.get("credential", "revoked-after-first"), null);
  staleDb.close();

  const current = await restoreBackup(
    second,
    f.secret,
    second + ".checkpoint.jws",
    f.anchor,
    join(f.root, "ok"),
    join(f.root, "ok-keys"),
    { head: retained, expectAnchorFingerprint: f.fingerprint },
  );
  assert.equal(current.rollbackFloorApplied, true);
  const okDb = new Store(join(f.root, "ok", "issuer.sqlite"));
  assert.equal(okDb.get("credential", "revoked-after-first").revoked, true);
  okDb.close();
  // A restored deployment continues the chain from the restored checkpoint.
  const continued = await createBackup(
    { ...f.c, data: join(f.root, "ok"), secrets: join(f.root, "ok-keys") },
    join(f.root, "three.enc.json"),
    f.secret,
  );
  assert.equal(continued.sequence, 3);
  assert.equal(continued.previousCheckpointDigest, retained.checkpointDigest);

  await assert.rejects(
    restoreBackup(
      second,
      f.secret,
      second + ".checkpoint.jws",
      f.anchor,
      join(f.root, "fp"),
      join(f.root, "fp-keys"),
      { expectAnchorFingerprint: "A".repeat(43) },
    ),
    /independently supplied fingerprint/,
  );
  await assert.rejects(
    restoreBackup(
      second,
      f.secret,
      second + ".checkpoint.jws",
      f.anchor,
      join(f.root, "dep"),
      join(f.root, "dep-keys"),
      { head: { ...retained, deploymentId: crypto.randomUUID() } },
    ),
    /different deployment/,
  );

  // Whole-host rollback: the local head regresses and the host signs a second, different sequence 2.
  writeFileSync(join(f.c.data, "backup-head.json"), oldLocalHead);
  const forked = join(f.root, "fork.enc.json");
  const fork = await createBackup(f.c, forked, f.secret);
  assert.equal(fork.sequence, 2);
  assert.notEqual(fork.head.checkpointDigest, retained.checkpointDigest);
  await assert.rejects(
    restoreBackup(
      forked,
      f.secret,
      forked + ".checkpoint.jws",
      f.anchor,
      join(f.root, "fork"),
      join(f.root, "fork-keys"),
      { head: retained },
    ),
    /Fork rejected/,
  );
  assert(!existsSync(join(f.root, "fork")));
  // Supplying the independently retained checkpoint at creation exposes the fork on the host itself...
  const retainedToken = readFileSync(second + ".checkpoint.jws", "utf8");
  await assert.rejects(
    createBackup(f.c, join(f.root, "x.enc.json"), f.secret, {
      previousCheckpoint: retainedToken,
    }),
    /Fork detected/,
  );
  assert(!existsSync(join(f.root, "x.enc.json")));
  assert(!existsSync(join(f.c.data, "backup-head.lock")));
  // ...and after a rollback to before it, the chain resumes above the retained sequence.
  writeFileSync(join(f.c.data, "backup-head.json"), oldLocalHead);
  const resumed = await createBackup(
    f.c,
    join(f.root, "resumed.enc.json"),
    f.secret,
    { previousCheckpoint: retainedToken },
  );
  assert.equal(resumed.sequence, 3);
  assert.equal(resumed.previousCheckpointDigest, retained.checkpointDigest);
  const against = (file, name, head = retained) =>
    restoreBackup(
      file,
      f.secret,
      file + ".checkpoint.jws",
      f.anchor,
      join(f.root, name),
      join(f.root, name + "-keys"),
      { head },
    );
  const successor = await against(join(f.root, "resumed.enc.json"), "succ");
  assert.equal(successor.chainContinuity, "direct-successor");
  assert.equal(current.chainContinuity, "exact-head");
  await assert.rejects(
    against(second, "oldtrust", { ...retained, trustVersion: 2 }),
    /trust version is older/,
  );
  // A forked history that runs AHEAD of the kept head: the direct successor must descend from it,
  // and anything further is accepted only with an explicit unverified-gap report.
  writeFileSync(join(f.c.data, "backup-head.json"), oldLocalHead);
  await createBackup(f.c, join(f.root, "f2.enc.json"), f.secret);
  const f3 = await createBackup(f.c, join(f.root, "f3.enc.json"), f.secret);
  assert.equal(f3.sequence, 3);
  await assert.rejects(
    against(join(f.root, "f3.enc.json"), "f3"),
    /does not descend from the retained head/,
  );
  assert(!existsSync(join(f.root, "f3")));
  await createBackup(f.c, join(f.root, "f4.enc.json"), f.secret);
  const gap = await against(join(f.root, "f4.enc.json"), "f4");
  assert.equal(gap.rollbackFloorApplied, true);
  assert.equal(gap.chainContinuity, "unverified-gap");
  // A bare minimum sequence is not a floor while the anchor file itself is unpinned.
  const bare = await verifyRetained(second, second + ".checkpoint.jws", f.anchor, {
    minSequence: 2,
  });
  assert.equal(bare.rollbackFloorApplied, false);
  const pinned = await verifyRetained(second, second + ".checkpoint.jws", f.anchor, {
    minSequence: 2,
    expectAnchorFingerprint: f.fingerprint,
  });
  assert.equal(pinned.rollbackFloorApplied, true);
  await assert.rejects(
    verifyRetained(second, second + ".checkpoint.jws", f.anchor, { minSequence: 0 }),
    /positive integer/,
  );
  // One encoding only: padding or inner whitespace is not the same checkpoint.
  for (const [n, alter] of [["pad", (x) => x + "="], ["space", (x) => x.replace(".", ". ")]]) {
    const cp = join(f.root, n + ".jws");
    writeFileSync(cp, alter(retainedToken));
    await assert.rejects(
      verifyRetained(second, cp, f.anchor),
      /Invalid checkpoint encoding/,
    );
  }
  const newline = join(f.root, "newline.jws");
  writeFileSync(newline, retainedToken + "\r\n");
  const tolerant = await verifyRetained(second, newline, f.anchor, { head: retained });
  assert.equal(tolerant.head.checkpointDigest, retained.checkpointDigest);
});

test("checkpoint authority, schema, interruption lock and archive bindings fail closed before plaintext is written", async (t) => {
  const f = await fixture(t, "bindings");
  const path = join(f.root, "b.enc.json");
  const made = await createBackup(f.c, path, f.secret);
  const operator = JSON.parse(
    readFileSync(join(f.c.secrets, "operator", "key.json")),
  );
  const genuine = (
    await verifyCheckpoint(
      readFileSync(path + ".checkpoint.jws", "utf8"),
      operator.publicKey,
    )
  ).payload;
  const attempt = async (payload, key, pattern, name, floor = {}) => {
    const cp = join(f.root, name + ".jws");
    writeFileSync(
      cp,
      await sign(payload, key, { typ: "backup-checkpoint+jwt" }),
    );
    await assert.rejects(
      restoreBackup(
        path,
        f.secret,
        cp,
        f.anchor,
        join(f.root, name),
        join(f.root, name + "-keys"),
        floor,
      ),
      pattern,
    );
    assert(!existsSync(join(f.root, name)));
  };
  // A foreign PQ key claiming a higher sequence is not authority.
  const foreign = await keypair();
  await attempt(
    { ...genuine, sequence: 99 },
    foreign.privateKey,
    /signature|verification/i,
    "foreign",
    { minSequence: 2 },
  );
  // Owner-signed but malformed or internally inconsistent checkpoints.
  await attempt(
    { ...genuine, checkpointVersion: 3 },
    operator.privateKey,
    /Unsupported checkpoint/,
    "v3",
  );
  await attempt(
    { ...genuine, sequence: 0 },
    operator.privateKey,
    /Unsupported checkpoint/,
    "seq0",
  );
  await attempt(
    { ...genuine, sequence: "7" },
    operator.privateKey,
    /Unsupported checkpoint/,
    "seqtext",
  );
  await attempt(
    { ...genuine, trustVersion: 2 },
    operator.privateKey,
    /trust version differs/,
    "trustversion",
  );
  await attempt(
    { ...genuine, trustDigest: genuine.backupDigest },
    operator.privateKey,
    /trust checkpoint mismatch/,
    "trustdigest",
  );
  await attempt(
    { ...genuine, deploymentId: "other", iss: "other" },
    operator.privateKey,
    /./,
    "deployment",
  );
  await attempt(
    { ...genuine, iss: "someone-else" },
    operator.privateKey,
    /binding is invalid/,
    "issuer",
  );
  await attempt(
    { ...genuine, exp: now() - 5, iat: now() - 10 },
    operator.privateKey,
    /./,
    "expired",
  );
  // A version 1 checkpoint (no sequence) can never satisfy a positive floor.
  const { checkpointVersion, sequence, previousCheckpointDigest, trustVersion, ...legacy } =
    genuine;
  await attempt(legacy, operator.privateKey, /Rollback rejected/, "legacy", {
    minSequence: 1,
  });
  await attempt(legacy, operator.privateKey, /Rollback rejected/, "legacyhead", {
    head: made.head,
  });
  // It still restores when the owner explicitly supplies no floor, and reports that honestly.
  const legacyPath = join(f.root, "legacy-ok.jws");
  writeFileSync(
    legacyPath,
    await sign(legacy, operator.privateKey, { typ: "backup-checkpoint+jwt" }),
  );
  const legacyRestore = await restoreBackup(
    path,
    f.secret,
    legacyPath,
    f.anchor,
    join(f.root, "legacy-ok"),
    join(f.root, "legacy-ok-keys"),
  );
  assert.equal(legacyRestore.rollbackFloorApplied, false);

  // Interrupted earlier run: lock remains, nothing new is signed or written.
  writeFileSync(join(f.c.data, "backup-head.lock"), "stale");
  const blocked = join(f.root, "blocked.enc.json");
  await assert.rejects(createBackup(f.c, blocked, f.secret), /interrupted/);
  assert(!existsSync(blocked));
  assert.equal(readFileSync(join(f.c.data, "backup-head.lock"), "utf8"), "stale");
  unlinkSync(join(f.c.data, "backup-head.lock"));
  // Existing outputs are never overwritten.
  await assert.rejects(createBackup(f.c, path, f.secret), /overwrite/);
  assert(!existsSync(join(f.c.data, "backup-head.lock")));
  assert.deepEqual(
    JSON.parse(readFileSync(join(f.c.data, "backup-head.json"))),
    made.head,
  );
  // An operator key that is not the pinned anchor cannot mint checkpoints.
  writeFileSync(
    join(f.c.secrets, "operator", "key.json"),
    JSON.stringify(foreign),
  );
  await assert.rejects(
    createBackup(f.c, join(f.root, "wrongop.enc.json"), f.secret),
    /differs from the pinned trust anchor/,
  );
  assert(!existsSync(join(f.root, "wrongop.enc.json")));
});

test("crafted archives under the real secret and anchor are rejected in memory; the recovery secret never enters an archive", async (t) => {
  const f = await fixture(t, "archive");
  writeFileSync(join(f.c.secrets, "recovery-secret.txt"), f.secret);
  const good = join(f.root, "good.enc.json");
  await createBackup(f.c, good, f.secret);
  await restoreBackup(
    good,
    f.secret,
    good + ".checkpoint.jws",
    f.anchor,
    join(f.root, "good"),
    join(f.root, "good-keys"),
  );
  assert(existsSync(join(f.root, "good-keys", "operator", "key.json")));
  assert(!existsSync(join(f.root, "good-keys", "recovery-secret.txt")));
  const { scryptSync, createCipheriv, randomBytes } = await import("node:crypto");
  const { gzipSync } = await import("node:zlib");
  const operator = JSON.parse(
    readFileSync(join(f.c.secrets, "operator", "key.json")),
  );
  const b64 = (name) => readFileSync(join(f.c.data, name)).toString("base64");
  const base = () => [
    { path: "data/trust.jws", data: b64("trust.jws") },
    { path: "data/deployment.json", data: b64("deployment.json") },
    { path: "data/anchor.json", data: b64("anchor.json") },
  ];
  const deploymentId = JSON.parse(readFileSync(join(f.c.data, "deployment.json"))).id;
  const crafted = async (name, files, pattern) => {
    const salt = randomBytes(32),
      iv = randomBytes(12),
      key = scryptSync(f.secret, salt, 32, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from("did.org.nz-backup-v1"));
    const ciphertext = Buffer.concat([
      cipher.update(gzipSync(Buffer.from(JSON.stringify({ version: 1, files })))),
      cipher.final(),
    ]);
    const path = join(f.root, name + ".enc.json");
    writeFileSync(
      path,
      JSON.stringify({
        version: 1,
        kdf: "scrypt-N131072-r8-p1",
        salt: salt.toString("base64"),
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        ciphertext: ciphertext.toString("base64"),
      }),
    );
    writeFileSync(
      path + ".checkpoint.jws",
      await sign(
        {
          iss: deploymentId,
          deploymentId,
          iat: now(),
          exp: now() + 600,
          backupDigest: hash(readFileSync(path)),
          trustDigest: hash(readFileSync(join(f.c.data, "trust.jws"))),
          checkpointVersion: 2,
          sequence: 9,
          previousCheckpointDigest: null,
          trustVersion: 1,
        },
        operator.privateKey,
        { typ: "backup-checkpoint+jwt" },
      ),
    );
    await assert.rejects(
      restoreBackup(
        path,
        f.secret,
        path + ".checkpoint.jws",
        f.anchor,
        join(f.root, name),
        join(f.root, name + "-keys"),
      ),
      pattern,
    );
    assert(!existsSync(join(f.root, name)), name + " wrote plaintext");
    assert(!existsSync(join(f.root, name + "-keys")));
    assert(!existsSync(join(f.root, "escaped.txt")));
  };
  const x = Buffer.from("x").toString("base64");
  await crafted("dotdot", [...base(), { path: "data/../../escaped.txt", data: x }], /Unsafe archive path/);
  await crafted("backslash", [...base(), { path: "data/..\\escaped.txt", data: x }], /Unsafe archive path/);
  await crafted("drive", [...base(), { path: "secrets/C:/escaped.txt", data: x }], /Unsafe archive path/);
  await crafted("root", [...base(), { path: "other/escaped.txt", data: x }], /Unsafe archive path/);
  await crafted("empty", [...base(), { path: "data/", data: x }], /Archive escape rejected/);
  await crafted("dup", [...base(), { path: "data/a", data: x }, { path: "data/a", data: x }], /Duplicate archive path/);
  await crafted("nodata", [...base(), { path: "data/a" }], /Unsafe archive path/);
  await crafted("notrust", base().slice(1), /lacks required data\/trust.jws/);
  const foreign = await keypair();
  await crafted(
    "anchor",
    [...base().slice(0, 2), { path: "data/anchor.json", data: Buffer.from(JSON.stringify(foreign.publicKey)).toString("base64") }],
    /different owner anchor/,
  );
  await crafted(
    "deployment",
    [base()[0], { path: "data/deployment.json", data: Buffer.from(JSON.stringify({ id: "other" })).toString("base64") }, base()[2]],
    /deployment differs/,
  );
});

test("retention package carries only allowlisted public or encrypted members and re-verifies after transport", async (t) => {
  const f = await fixture(t, "package");
  const path = join(f.root, "p.enc.json");
  const first = await createBackup(f.c, path, f.secret);
  writeFileSync(join(f.c.secrets, "recovery-secret.txt"), f.secret);
  const source = join(f.root, "source.zip");
  writeFileSync(source, "synthetic source bundle bytes");
  const dir = join(f.root, "retain");
  // Passing the PRIVATE operator key file as the anchor must still package a public-only anchor.
  const manifest = await createPackage(
    {
      input: path,
      checkpoint: path + ".checkpoint.jws",
      anchor: join(f.c.secrets, "operator", "key.json"),
      sourceBundle: source,
    },
    dir,
  ).catch(() => null);
  assert.equal(manifest, null, "a key-pair file is not a public anchor");
  assert(!existsSync(dir));
  for (const bad of ["manifest.json", "HEAD.JSON", ".hidden.zip"]) {
    writeFileSync(join(f.root, bad), "x");
    await assert.rejects(
      createPackage(
        { input: path, checkpoint: path + ".checkpoint.jws", anchor: f.anchor, sourceBundle: join(f.root, bad) },
        dir,
      ),
      /reserved, hidden or duplicated/,
    );
    assert(!existsSync(dir));
  }
  // The operator's PRIVATE JWK mistakenly given as the anchor: only its public part may be packaged.
  const privateJwk = join(f.root, "operator-private.json");
  writeFileSync(
    privateJwk,
    JSON.stringify(JSON.parse(readFileSync(join(f.c.secrets, "operator", "key.json"))).privateKey),
  );
  const made = await createPackage(
    {
      input: path,
      checkpoint: path + ".checkpoint.jws",
      anchor: privateJwk,
      sourceBundle: source,
    },
    dir,
  );
  assert.deepEqual(made.unauthenticatedMembers, ["MANIFEST.json", "source.zip"]);
  assert.deepEqual(readdirSync(dir).sort(), [
    "HEAD.json",
    "MANIFEST.json",
    "README-RESTORE.txt",
    "owner-anchor.json",
    "p.enc.json",
    "p.enc.json.checkpoint.jws",
    "source.zip",
  ]);
  const operator = JSON.parse(
    readFileSync(join(f.c.secrets, "operator", "key.json")),
  );
  for (const name of readdirSync(dir)) {
    const text = readFileSync(join(dir, name), "latin1");
    assert(!text.includes(f.secret), name + " leaked the recovery secret");
    assert(
      !text.includes(operator.privateKey.priv),
      name + " leaked operator private material",
    );
  }
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(dir, "owner-anchor.json")))).sort(), ["alg", "kty", "pub"]);
  await assert.rejects(
    createPackage(
      { input: path, checkpoint: path + ".checkpoint.jws", anchor: f.anchor },
      dir,
    ),
    /already exists/,
  );

  const ok = await verifyPackage(dir, {
    expectAnchorFingerprint: f.fingerprint,
    head: first.head,
  });
  assert.equal(ok.rollbackFloorApplied, true);
  assert.equal(ok.head.sequence, 1);
  assert.deepEqual(ok.unauthenticatedMembers, ["MANIFEST.json", "source.zip"]);
  await assert.rejects(verifyPackage(dir), /independently kept/);
  await assert.rejects(
    verifyPackage(dir, { expectAnchorFingerprint: "B".repeat(43) }),
    /independently supplied fingerprint/,
  );
  // A newer independently kept head exposes a stale package without any secret.
  f.revoke("later");
  const newer = await createBackup(f.c, join(f.root, "q.enc.json"), f.secret);
  await assert.rejects(
    verifyPackage(dir, {
      expectAnchorFingerprint: f.fingerprint,
      head: newer.head,
    }),
    /Rollback rejected/,
  );

  const copy = (name) => {
    const target = join(f.root, name);
    mkdirSync(target);
    for (const n of readdirSync(dir))
      writeFileSync(join(target, n), readFileSync(join(dir, n)));
    return target;
  };
  const floor = { expectAnchorFingerprint: f.fingerprint };
  const extra = copy("extra");
  writeFileSync(join(extra, "recovery-secret.txt"), "should never travel");
  await assert.rejects(verifyPackage(extra, floor), /Unexpected package content/);
  const flipped = copy("flipped");
  const bytes = readFileSync(join(flipped, "p.enc.json"));
  bytes[bytes.length - 20] ^= 1;
  writeFileSync(join(flipped, "p.enc.json"), bytes);
  await assert.rejects(verifyPackage(flipped, floor), /differs from manifest/);
  // Rewriting the unsigned manifest to match altered ciphertext still fails the signed checkpoint.
  const rewritten = copy("rewritten");
  writeFileSync(join(rewritten, "p.enc.json"), bytes);
  const m = JSON.parse(readFileSync(join(rewritten, "MANIFEST.json")));
  const { createHash } = await import("node:crypto");
  m.files.find((x) => x.name === "p.enc.json").sha512 = createHash("sha512")
    .update(bytes)
    .digest("hex");
  writeFileSync(join(rewritten, "MANIFEST.json"), JSON.stringify(m));
  await assert.rejects(
    verifyPackage(rewritten, floor),
    /differs from independently retained checkpoint/,
  );
  // Substituting an attacker anchor and attacker-signed checkpoint fails the independent fingerprint.
  const swapped = copy("swapped");
  const attacker = await keypair();
  const cpName = "p.enc.json.checkpoint.jws";
  const forgedToken = await sign(
    {
      ...(await verifyCheckpoint(readFileSync(join(dir, cpName), "utf8"), operator.publicKey)).payload,
      sequence: 50,
    },
    attacker.privateKey,
    { typ: "backup-checkpoint+jwt" },
  );
  writeFileSync(join(swapped, cpName), forgedToken);
  writeFileSync(join(swapped, "owner-anchor.json"), JSON.stringify(attacker.publicKey));
  const sm = JSON.parse(readFileSync(join(swapped, "MANIFEST.json")));
  for (const n of [cpName, "owner-anchor.json"]) {
    const b = readFileSync(join(swapped, n));
    Object.assign(sm.files.find((x) => x.name === n), {
      bytes: b.length,
      sha512: createHash("sha512").update(b).digest("hex"),
    });
  }
  writeFileSync(join(swapped, "MANIFEST.json"), JSON.stringify(sm));
  await assert.rejects(
    verifyPackage(swapped, floor),
    /independently supplied fingerprint/,
  );
  // An attacker who also rewrites the unsigned manifest still cannot lower the packaged head,
  // alter the restore notes, add a member or lie in the manifest summary.
  const digestOf = (b) => createHash("sha512").update(b).digest("hex");
  const rewrite = (name, change) => {
    const target = copy(name);
    const mf = JSON.parse(readFileSync(join(target, "MANIFEST.json")));
    change(target, mf);
    for (const entry of mf.files) {
      const b = readFileSync(join(target, entry.name));
      Object.assign(entry, { bytes: b.length, sha512: digestOf(b) });
    }
    writeFileSync(join(target, "MANIFEST.json"), JSON.stringify(mf));
    return target;
  };
  await assert.rejects(
    verifyPackage(
      rewrite("lowhead", (d) => {
        const h = JSON.parse(readFileSync(join(d, "HEAD.json")));
        writeFileSync(join(d, "HEAD.json"), JSON.stringify({ ...h, sequence: 0 }));
      }),
      floor,
    ),
    /Packaged head differs/,
  );
  await assert.rejects(
    verifyPackage(
      rewrite("readme", (d) =>
        writeFileSync(
          join(d, "README-RESTORE.txt"),
          readFileSync(join(d, "README-RESTORE.txt"), "utf8").replace(f.fingerprint, "C".repeat(43)),
        ),
      ),
      floor,
    ),
    /restore notes differ/,
  );
  await assert.rejects(
    verifyPackage(
      rewrite("added", (d, mf) => {
        writeFileSync(join(d, "notes.txt"), "smuggled");
        mf.files.push({ role: "notes", name: "notes.txt" });
      }),
      floor,
    ),
    /Unknown or repeated package role/,
  );
  await assert.rejects(
    verifyPackage(
      rewrite("second-source", (d, mf) => {
        writeFileSync(join(d, "other.zip"), "smuggled");
        mf.files.push({ role: "source-bundle", name: "other.zip" });
      }),
      floor,
    ),
    /Unknown or repeated package role/,
  );
  await assert.rejects(
    verifyPackage(rewrite("summary", (d, mf) => { mf.trustVersion = 7; }), floor),
    /Manifest summary differs/,
  );
  const traversal = copy("traversal");
  const tm = JSON.parse(readFileSync(join(traversal, "MANIFEST.json")));
  tm.files.push({ role: "source-bundle", name: "../p.enc.json", bytes: 1, sha512: "0" });
  writeFileSync(join(traversal, "MANIFEST.json"), JSON.stringify(tm));
  await assert.rejects(verifyPackage(traversal, floor), /Unsafe or duplicate/);
});

test("restore CLI refuses to proceed silently without an independent rollback floor", async (t) => {
  const f = await fixture(t, "cli");
  const path = join(f.root, "c.enc.json");
  const made = await createBackup(f.c, path, f.secret);
  const secretFile = join(f.root, "secret.txt");
  writeFileSync(secretFile, f.secret + "\n");
  const script = fileURLToPath(new URL("../scripts/backup.mjs", import.meta.url));
  const run = (name, ...extra) =>
    spawnSync(
      process.execPath,
      [
        script,
        "restore",
        "--in", path,
        "--password-file", secretFile,
        "--checkpoint", path + ".checkpoint.jws",
        "--anchor", f.anchor,
        "--data-target", join(f.root, name),
        "--secrets-target", join(f.root, name + "-keys"),
        ...extra,
      ],
      { encoding: "utf8" },
    );
  const silent = run("none");
  assert.notEqual(silent.status, 0);
  assert.match(silent.stderr, /independently retained floor/);
  assert(!existsSync(join(f.root, "none")));
  const wrongAck = run("ack", "--no-independent-head", "yes");
  assert.notEqual(wrongAck.status, 0);
  const acknowledged = run("ack", "--no-independent-head", "acknowledged");
  assert.equal(acknowledged.status, 0, acknowledged.stderr);
  assert.match(acknowledged.stdout, /WARNING: restored WITHOUT/);
  assert.match(acknowledged.stdout, /"rollbackFloorApplied": false/);
  const headFile = join(f.root, "kept-head.json");
  writeFileSync(headFile, JSON.stringify(made.head));
  const floored = run("head", "--head", headFile, "--anchor-fingerprint", f.fingerprint);
  assert.equal(floored.status, 0, floored.stderr);
  assert.match(floored.stdout, /"rollbackFloorApplied": true/);
  assert.match(floored.stdout, /"anchorIndependentlyConfirmed": true/);
  assert.doesNotMatch(floored.stdout + floored.stderr + acknowledged.stdout, new RegExp(f.secret.slice(0, 24)));
  for (const [n, extra, pattern] of [
    ["zero", ["--min-sequence", "0"], /positive integer/],
    ["text", ["--min-sequence", "two"], /positive integer/],
    ["typo", ["--haed", headFile], /Unknown or repeated flag/],
    ["twice", ["--head", headFile, "--head", headFile], /Unknown or repeated flag/],
  ]) {
    const r = run(n, ...extra);
    assert.notEqual(r.status, 0, n);
    assert.match(r.stderr, pattern);
    assert(!existsSync(join(f.root, n)));
  }
  // A secret mistakenly passed where JSON is expected is not echoed.
  const leak = run("leak", "--head", secretFile);
  assert.notEqual(leak.status, 0);
  assert.match(leak.stderr, /Not valid JSON: secret\.txt/);
  assert.doesNotMatch(leak.stderr + leak.stdout, new RegExp(f.secret.slice(0, 8)));
  const above = run("above", "--min-sequence", "2");
  assert.notEqual(above.status, 0);
  assert.match(above.stderr, /Rollback rejected/);
  assert(!existsSync(join(f.root, "above")));
  const verify = spawnSync(
    process.execPath,
    [script, "verify", "--in", path, "--checkpoint", path + ".checkpoint.jws", "--anchor", f.anchor, "--anchor-fingerprint", f.fingerprint, "--head", headFile],
    { encoding: "utf8" },
  );
  assert.equal(verify.status, 0, verify.stderr);
  assert.match(verify.stdout, /"sequence": 1/);
});

test("a backup carries the sign-in provider's key file, pairwise secret included, through a restore", async (t) => {
  const { initProviderKeys } = await import("../scripts/oidc.mjs");
  const { loadProviderKeys } = await import("../src/provider.mjs");
  const root = mkdtempSync(join(tmpdir(), "did-backup-oidc-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const c = { data: join(root, "data"), secrets: join(root, "keys"), issuer: "https://issuer.test", rp: "https://rp.test", wallet: "https://wallet.test" };
  await setup(c);
  await initProviderKeys(c);
  const before = loadProviderKeys(c.secrets);
  const path = join(root, "recovery.enc.json"), secret = random() + random();
  await createBackup(c, path, secret);
  const keyTarget = join(root, "restore-keys");
  await restoreBackup(path, secret, path + ".checkpoint.jws", join(c.data, "anchor.json"), join(root, "restore"), keyTarget);
  const after = loadProviderKeys(keyTarget);
  assert.equal(after.pairwiseSalt, before.pairwiseSalt);
  assert.deepEqual(after.jwks.keys.map((k) => k.kid), before.jwks.keys.map((k) => k.kid));
  assert.deepEqual(after, before);
});
