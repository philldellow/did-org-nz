import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setup } from "../src/setup.mjs";
import { Store } from "../src/store.mjs";
import { sign, verify, keypair, now, ALG } from "../src/crypto.mjs";
import { prepareKeyOperation, applyKeyOperation } from "../scripts/key-ops.mjs";

async function fixture(t) {
  const path = mkdtempSync(join(tmpdir(), "did-keyops-test-"));
  const c = {
    data: join(path, "data"),
    secrets: join(path, "secrets"),
    issuer: "https://issuer.example.test",
    rp: "https://rp.example.test",
    wallet: "https://wallet.example.test",
  };
  const keys = await setup(c);
  t.after(() => rmSync(path, { recursive: true, force: true }));
  const approve = (payload) =>
    sign(payload, keys.operator.privateKey, { typ: "operator-approval+jwt" });
  const trust = async () =>
    verify(
      readFileSync(join(c.data, "trust.jws"), "utf8"),
      keys.operator.publicKey,
      { typ: "trust-bundle+jwt", issuer: keys.deployment.id },
    );
  return { c, keys, approve, trust };
}

test("PQ approved normal rotation preserves historical verification; compromise and algorithm disable are distinct signed updates", async (t) => {
  const f = await fixture(t),
    initial = await f.trust();
  const oldCredential = await sign(
    { iss: f.c.issuer, iat: now(), exp: now() + 600, subject: "synthetic" },
    f.keys.issuer.privateKey,
    { typ: "vc+jwt", kid: initial.keys[0].id },
  );
  const operation = await prepareKeyOperation(f.c, { action: "rotate" });
  assert.equal(
    (await f.trust()).version,
    1,
    "prepare must not change live trust",
  );
  assert.equal(
    JSON.parse(readFileSync(join(f.c.secrets, "issuer", "key.json"))).kid,
    undefined,
    "prepare must not switch active key",
  );
  const approval = await f.approve(operation),
    result = await applyKeyOperation(f.c, approval);
  assert.equal(result.trustVersion, 2);
  const rotated = await f.trust();
  assert.equal(rotated.keys.length, 2);
  assert.equal(rotated.keys[0].compromised, false);
  assert.equal(
    (
      await verify(oldCredential, rotated.keys[0].publicKey, {
        typ: "vc+jwt",
        issuer: f.c.issuer,
      })
    ).subject,
    "synthetic",
  );
  const active = JSON.parse(
    readFileSync(join(f.c.secrets, "issuer", "key.json")),
  );
  assert.equal(active.kid, rotated.keys[1].id);
  const newCredential = await sign(
    { iss: f.c.issuer, iat: now(), exp: now() + 600 },
    active.privateKey,
    { typ: "vc+jwt", kid: active.kid },
  );
  await verify(newCredential, rotated.keys[1].publicKey, {
    typ: "vc+jwt",
    issuer: f.c.issuer,
  });
  await assert.rejects(applyKeyOperation(f.c, approval), /consumed/);
  const compromise = await prepareKeyOperation(f.c, {
    action: "compromise-key",
    keyId: initial.keys[0].id,
  });
  await applyKeyOperation(f.c, await f.approve(compromise));
  const compromised = await f.trust();
  assert.equal(compromised.version, 3);
  assert.equal(compromised.keys[0].compromised, true);
  assert.equal(compromised.keys[1].compromised, false);
  // Signature mathematics still works for a compromised key; verifier trust policy MUST reject it.
  await verify(oldCredential, compromised.keys[0].publicKey, {
    typ: "vc+jwt",
    issuer: f.c.issuer,
  });
  assert.equal(
    compromised.keys
      .filter((k) => !k.compromised)
      .some((k) => k.id === initial.keys[0].id),
    false,
  );
  const disable = await prepareKeyOperation(f.c, {
    action: "disable-algorithm",
    algorithm: ALG,
  });
  await applyKeyOperation(f.c, await f.approve(disable));
  const disabled = await f.trust();
  assert.equal(disabled.version, 4);
  assert.deepEqual(disabled.algorithms, []);
  assert.equal(
    disabled.keys.length,
    2,
    "disabling policy does not reset subject/issuer history",
  );
});

test("sensitive key operations reject unsigned, altered, foreign, expired and replayed approvals or stale configuration", async (t) => {
  const f = await fixture(t),
    operation = await prepareKeyOperation(f.c, { action: "rotate" });
  await assert.rejects(applyKeyOperation(f.c, "unsigned-operation"));
  await assert.rejects(
    applyKeyOperation(
      f.c,
      await f.approve({
        ...operation,
        replacementKeyId: f.c.issuer + "#substituted",
      }),
    ),
    /altered/,
  );
  const attacker = await keypair();
  await assert.rejects(
    applyKeyOperation(
      f.c,
      await sign(operation, attacker.privateKey, {
        typ: "operator-approval+jwt",
      }),
    ),
  );
  const expired = { ...operation, iat: now() - 121, exp: now() - 1 };
  const db = new Store(join(f.c.data, "issuer.sqlite"));
  db.put("key-operation", expired.nonce, { payload: expired, used: false });
  db.close();
  await assert.rejects(
    applyKeyOperation(f.c, await f.approve(expired)),
    /exp|expired/i,
  );
  const pending = await prepareKeyOperation(f.c, { action: "rotate" });
  const competing = await prepareKeyOperation(f.c, {
    action: "compromise-key",
    keyId: f.c.issuer + "#issuer-1",
  });
  await applyKeyOperation(f.c, await f.approve(competing));
  await assert.rejects(
    applyKeyOperation(f.c, await f.approve(pending)),
    /configuration|authorised/,
  );
});

test("staged replacement key substitution cannot pass an otherwise valid operator approval", async (t) => {
  const f = await fixture(t),
    operation = await prepareKeyOperation(f.c, { action: "rotate" });
  const path = join(
    f.c.secrets,
    "operator",
    "staged",
    operation.nonce + ".json",
  );
  const replacement = JSON.parse(readFileSync(path)),
    attacker = await keypair();
  writeFileSync(
    path,
    JSON.stringify({ ...replacement, privateKey: attacker.privateKey }),
  );
  await assert.rejects(
    applyKeyOperation(f.c, await f.approve(operation)),
    /Staged issuer private key/,
  );
  assert.equal((await f.trust()).version, 1);
});
