// Edge cases of the owner-anchor continuity rules (public/authority-core.js through the server
// binding), on real ML-DSA-87 objects. Complements tests/anchor-succession.test.mjs.
import test from "node:test";
import assert from "node:assert/strict";
import { keypair, sign, thumbprint, now } from "../src/crypto.mjs";
import * as a from "../src/authority.mjs";

const id = "deployment-edge";
const commit = async (anchor, recovery, generation, signer = anchor) =>
  sign(await a.commitmentPayload({ deploymentId: id, anchor: anchor.publicKey, recoveryKey: recovery.publicKey, generation }), signer.privateKey, { typ: a.COMMITMENT_TYP });
const succeed = async ({ generation, from, by, to, next, signer = by, change = {} }) =>
  sign({
    iss: id, v: 1, deploymentId: id, generation,
    previousAnchorThumbprint: await thumbprint(from.publicKey),
    newAnchor: to.publicKey, newAnchorThumbprint: await thumbprint(to.publicKey),
    nextRecoveryKey: next.publicKey, nextRecoveryThumbprint: await thumbprint(next.publicKey),
    minTrustVersion: generation + 1, reason: "rotation", iat: now(), ...change,
  }, signer.privateKey, { typ: a.SUCCESSION_TYP });
const keys = (n) => Promise.all(Array.from({ length: n }, () => keypair()));

test("public key encoding: only exactly 3456 base64url characters are a key", async () => {
  const [k] = await keys(1), pub = k.publicKey.pub;
  const { publicOnly } = await import("../src/crypto.mjs");
  const core = (await import("../public/authority-core.js")).makeAuthority({ publicOnly });
  assert.equal(core.pqKey(k.publicKey).pub, pub);
  for (const bad of [pub.slice(1), pub + "A", pub.slice(0, -1) + "=", pub.slice(0, -1) + "+", pub.slice(0, -1) + "/", pub.slice(0, -1) + "\n", pub + "\n", " " + pub.slice(1)])
    assert.throws(() => core.pqKey({ ...k.publicKey, pub: bad }), "accepted a malformed key of length " + bad.length);
  for (const bad of [undefined, null, 5, [pub], { toString: () => pub }])
    assert.throws(() => core.pqKey({ ...k.publicKey, pub: bad }));
});

test("history out of order, forged, conflicting, reusing retired keys or dated in the future", async () => {
  const [a1, r1, a2, r2, a3, r3, stranger] = await keys(7);
  const pinned = (await a.advanceAuthority(a.initialAuthority(a1.publicKey, id), { commitment: await commit(a1, r1, 1) })).state;
  const s1 = await succeed({ generation: 1, from: a1, by: r1, to: a2, next: r2 }),
    s2 = await succeed({ generation: 2, from: a2, by: r2, to: a3, next: r3 });

  // In order: two generations, floor from the last, both retired pairs remembered.
  const two = await a.advanceAuthority(pinned, { successions: [s1, s2] });
  assert.deepEqual([two.state.generation, two.state.minTrustVersion, two.state.adopted.length, two.state.retired.length, two.stranded], [3, 3, 2, 4, false]);
  assert.equal(await thumbprint(two.state.anchor), await thumbprint(a3.publicKey));
  // The stored form survives being written and read back, and re-reading the history changes nothing.
  const again = await a.advanceAuthority(JSON.parse(JSON.stringify(two.state)), { successions: [s1, s2] });
  assert.deepEqual([again.changed, again.stranded], [false, false]);
  assert.deepEqual(again.state, two.state);

  // Out of order: the later step first. Nothing is adopted and the client must fail closed.
  const shuffled = await a.advanceAuthority(pinned, { successions: [s2, s1] });
  assert.deepEqual([shuffled.stranded, shuffled.changed, shuffled.state.generation], [true, false, 1]);
  // The first step withheld: same.
  const gap = await a.advanceAuthority(pinned, { successions: [s2] });
  assert.deepEqual([gap.stranded, gap.changed], [true, false]);

  // Forged at the pinned generation: by the anchor itself, by a stranger, by the NEXT recovery key.
  for (const signer of [a1, stranger, r2])
    await assert.rejects(a.advanceAuthority(pinned, { successions: [await succeed({ generation: 1, from: a1, by: r1, to: a2, next: r2, signer })] }));
  // A genuine first step followed by a forged second: refused as a whole, nothing half-applied is returned.
  await assert.rejects(a.advanceAuthority(pinned, { successions: [s1, await succeed({ generation: 2, from: a2, by: r2, to: a3, next: r3, signer: r1 })] }));

  // After the first step, the new anchor alone cannot name a different recovery key.
  const moved = (await a.advanceAuthority(pinned, { successions: [s1] })).state;
  await assert.rejects(a.advanceAuthority(moved, { commitment: await commit(a2, stranger, 2), successions: [s1] }), /conflicts with the pinned one/);
  // A commitment signed by the retired anchor about the retired anchor is simply not about us.
  assert.equal((await a.advanceAuthority(moved, { commitment: await commit(a1, stranger, 1), successions: [s1] })).changed, false);

  // Retired keys cannot come back in either role, and every key has one role.
  for (const [to, next] of [[a1, r3], [a3, r1], [a3, a1], [a2, r3], [a3, r2], [a3, a3]])
    await assert.rejects(a.advanceAuthority(moved, { successions: [s1, await succeed({ generation: 2, from: a2, by: r2, to, next })] }));

  // Dated beyond clock tolerance, a floor below the current one, an unknown reason, a huge floor.
  for (const change of [{ iat: now() + 3600 }, { minTrustVersion: 1 }, { reason: "because" }, { minTrustVersion: 2 ** 31 + 1 }, { v: 2 }, { deploymentId: "other" }])
    await assert.rejects(a.advanceAuthority(moved, { successions: [s1, await succeed({ generation: 2, from: a2, by: r2, to: a3, next: r3, change })] }), JSON.stringify(change));

  // Things that are not signed objects at all.
  for (const junk of [[5], ["x"], [null], ["a.b.c"], "s1", [s1.slice(0, -10) + "AAAAAAAAAA"]])
    await assert.rejects(a.advanceAuthority(pinned, { successions: junk }));
});

test("a client that never recorded a recovery key cannot be walked through a succession", async () => {
  const [a1, r1, a2, r2] = await keys(4);
  const s1 = await succeed({ generation: 1, from: a1, by: r1, to: a2, next: r2 });
  const fresh = a.initialAuthority(a1.publicKey, id);
  // What is published after a succession: the history and the NEW anchor's commitment.
  const after = await a.advanceAuthority(fresh, { commitment: await commit(a2, r2, 2), successions: [s1] });
  assert.deepEqual([after.stranded, after.changed, after.state.generation], [true, false, 0]);
  // Even handed the retired commitment together with the history it pins and follows in one
  // step (it is the genuine anchor's own statement); with an attacker's commitment it does not.
  const late = await a.advanceAuthority(fresh, { commitment: await commit(a1, r1, 1), successions: [s1] });
  assert.deepEqual([late.stranded, late.state.generation], [false, 2]);
  const [evil] = await keys(1);
  await assert.rejects(a.advanceAuthority(fresh, { commitment: await commit(a1, r1, 1, evil), successions: [s1] }));
});

test("the generation cap: sixteen is the last generation that can be reached", async () => {
  const anchors = await keys(17), recoveries = await keys(17);
  let state = (await a.advanceAuthority(a.initialAuthority(anchors[0].publicKey, id), { commitment: await commit(anchors[0], recoveries[0], 1) })).state;
  const history = [];
  for (let g = 1; g <= 15; g++) {
    history.push(await succeed({ generation: g, from: anchors[g - 1], by: recoveries[g - 1], to: anchors[g], next: recoveries[g] }));
    state = (await a.advanceAuthority(state, { successions: history })).state;
  }
  assert.deepEqual([state.generation, state.adopted.length], [16, 15]);
  // A fresh client can still follow the whole history from the start.
  const followed = await a.advanceAuthority(a.initialAuthority(anchors[0].publicKey, id), { commitment: await commit(anchors[0], recoveries[0], 1), successions: history });
  assert.deepEqual(followed.state, state);
  // Generation 16 cannot be succeeded, and a history longer than the cap is refused outright.
  const beyond = await succeed({ generation: 16, from: anchors[15], by: recoveries[15], to: anchors[16], next: recoveries[16] });
  await assert.rejects(a.advanceAuthority(state, { successions: [...history, beyond] }));
  await assert.rejects(a.advanceAuthority(state, { successions: [...history, beyond, beyond] }), /too long/);
});

test("a relying party that never recorded the recovery key refuses the replaced anchor and keeps its state", async (t) => {
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { Store } = await import("../src/store.mjs");
  const { pinnedAuthority } = await import("../src/authority-host.mjs");
  const root = mkdtempSync(join(tmpdir(), "did-rp0-")), db = new Store(join(root, "v.sqlite"));
  t.after(() => {
    db.close();
    try { rmSync(root, { recursive: true, force: true }); } catch { /* Windows keeps SQLite files briefly */ }
  });
  const [a1, r1, a2, r2] = await keys(4);
  const put = (name, value) => writeFileSync(join(root, name), typeof value === "string" ? value : JSON.stringify(value));
  put("anchor.json", a1.publicKey);
  const authority = pinnedAuthority({ data: root, db, deploymentId: id });
  assert.equal((await authority()).generation, 0);
  // The whole succession lands at once: new anchor file, history and the new anchor's commitment.
  put("anchor.json", a2.publicKey);
  put(a.SUCCESSION_FILE, [await succeed({ generation: 1, from: a1, by: r1, to: a2, next: r2 })]);
  put(a.COMMITMENT_FILE, await commit(a2, r2, 2));
  await assert.rejects(authority(), /not reachable/);
  await assert.rejects(pinnedAuthority({ data: root, db, deploymentId: id })(), /not reachable/, "a restart does not help");
  const kept = db.get("authority", "pinned");
  assert.deepEqual([kept.generation, await thumbprint(kept.anchor)], [0, await thumbprint(a1.publicKey)]);
  // Junk in the history is refused as invalid material, not followed.
  put(a.SUCCESSION_FILE, "not json");
  await assert.rejects(authority());
});
