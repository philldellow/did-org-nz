// The browser wallet binds public/authority-core.js to WebCrypto and the JOSE bundle exactly as
// below (public/wallet.js). This checks that binding against the server's, on real ML-DSA-87
// objects: same resulting state, same refusals. It does not execute wallet.js or a browser.
import test from "node:test";
import assert from "node:assert/strict";
import { jwtVerify, importJWK, calculateJwkThumbprint, decodeJwt, decodeProtectedHeader } from "jose";
import { keypair, sign, thumbprint, now } from "../src/crypto.mjs";
import * as server from "../src/authority.mjs";
import { makeAuthority } from "../public/authority-core.js";
import { publicAnchor } from "../public/trust-setup.js";

const ALG = "ML-DSA-87";
const verifySigned = async (jwt, jwk, typ, issuer) => {
  publicAnchor(jwk);
  if (typeof jwt !== "string" || jwt.length > 100000) throw new Error("Invalid signed object");
  const h = decodeProtectedHeader(jwt);
  if (h.alg !== ALG || h.typ !== typ || h.crit || h.jku || h.x5u || h.x5c) throw new Error("Unsupported");
  return (await jwtVerify(jwt, await importJWK(publicAnchor(jwk), ALG), { algorithms: [ALG], typ, ...(issuer ? { issuer } : {}), clockTolerance: 0 })).payload;
};
const sha256 = async (value) => {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)));
  let raw = "";
  for (const byte of digest) raw += String.fromCharCode(byte);
  return btoa(raw).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
};
const browser = makeAuthority({
  decodeJwt,
  publicOnly: publicAnchor,
  thumbprint: (key) => calculateJwkThumbprint(publicAnchor(key)),
  verify: (token, key, { typ, issuer }) => verifySigned(token, key, typ, issuer),
  hash: sha256,
  now: () => Math.floor(Date.now() / 1000),
});

test("browser binding follows a succession to the same state as the server and refuses the same forgeries", async () => {
  const id = "deployment-browser-binding";
  const [anchor, recovery, anchor2, recovery2, stranger] = await Promise.all([1, 2, 3, 4, 5].map(() => keypair()));
  const commit = async (signer, a, r, generation) =>
    sign(await server.commitmentPayload({ deploymentId: id, anchor: a.publicKey, recoveryKey: r.publicKey, generation }), signer.privateKey, { typ: server.COMMITMENT_TYP });
  const succession = async (signer, change = {}) =>
    sign({
      iss: id, v: 1, deploymentId: id, generation: 1,
      previousAnchorThumbprint: await thumbprint(anchor.publicKey),
      newAnchor: anchor2.publicKey, newAnchorThumbprint: await thumbprint(anchor2.publicKey),
      nextRecoveryKey: recovery2.publicKey, nextRecoveryThumbprint: await thumbprint(recovery2.publicKey),
      minTrustVersion: 7, reason: "compromise", iat: now(), ...change,
    }, signer.privateKey, { typ: server.SUCCESSION_TYP });
  const c1 = await commit(anchor, anchor, recovery, 1),
    s1 = await succession(recovery),
    c2 = await commit(anchor2, anchor2, recovery2, 2);

  for (const [name, material] of [["commitment only", { commitment: c1 }], ["full succession", { commitment: c2, successions: [s1] }]]) {
    // A wallet that pinned c1 earlier, then sees the published material.
    const start = async (api) => (await api.advanceAuthority(api.initialAuthority(anchor.publicKey, id), { commitment: c1 })).state;
    const a = await server.advanceAuthority(await start(server), material),
      b = await browser.advanceAuthority(await start(browser), material);
    assert.deepEqual(b, a, name);
  }
  const pinned = (await browser.advanceAuthority(browser.initialAuthority(anchor.publicKey, id), { commitment: c1 })).state;
  const moved = await browser.advanceAuthority(pinned, { commitment: c2, successions: [s1] });
  assert.equal(moved.state.generation, 2);
  assert.equal(moved.state.minTrustVersion, 7);
  assert.deepEqual(moved.state.anchor, publicAnchor(anchor2.publicKey));
  assert.equal(moved.stranded, false);
  // Never pinned: cannot follow, reports stranded, keeps the old anchor.
  const fresh = await browser.advanceAuthority(browser.initialAuthority(anchor.publicKey, id), { commitment: c2, successions: [s1] });
  assert.equal(fresh.stranded, true);
  assert.deepEqual(fresh.state.anchor, publicAnchor(anchor.publicKey));
  // Forgeries: signed by the retired anchor or a stranger; the anchor alone swapping the recovery key.
  for (const forged of [await succession(anchor), await succession(stranger), await succession(recovery, { minTrustVersion: 2 ** 40 })])
    await assert.rejects(browser.advanceAuthority(pinned, { successions: [forged] }));
  await assert.rejects(browser.advanceAuthority(pinned, { commitment: await commit(anchor, anchor, stranger, 1) }), /cannot change it/);
  // Private members never pass through the browser's key filter.
  assert.throws(() => browser.pqKey({ ...anchor.publicKey, priv: "x" }));
});

test("a verifier's pinned authority follows a succession; a checkpoint binds only under the anchor it was seen with", async (t) => {
  const { mkdtempSync, rmSync, writeFileSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { Store } = await import("../src/store.mjs");
  const { pinnedAuthority, bindingCheckpoint } = await import("../src/authority-host.mjs");
  const root = mkdtempSync(join(tmpdir(), "did-pin-")), db = new Store(join(root, "v.sqlite"));
  t.after(() => {
    db.close();
    try {
      rmSync(root, { recursive: true, force: true });
    } catch {
      /* Windows keeps SQLite files briefly */
    }
  });
  const id = "deployment-pin";
  const [anchor, recovery, anchor2, recovery2] = await Promise.all([1, 2, 3, 4].map(() => keypair()));
  const put = (name, value) => writeFileSync(join(root, name), typeof value === "string" ? value : JSON.stringify(value));
  const commit = async (a, r, generation) =>
    sign(await server.commitmentPayload({ deploymentId: id, anchor: a.publicKey, recoveryKey: r.publicKey, generation }), a.privateKey, { typ: server.COMMITMENT_TYP });
  const authority = pinnedAuthority({ data: root, db, deploymentId: id });
  const binding = async (state) => bindingCheckpoint(db.get("checkpoint", "trust"), state, await thumbprint(state.anchor));
  put("anchor.json", anchor.publicKey);
  assert.equal((await authority()).generation, 0);
  put(server.COMMITMENT_FILE, await commit(anchor, recovery, 1));
  // Untagged (written by an older version) and huge: binds under the original anchor only.
  db.put("checkpoint", "trust", { version: 2 ** 30, digest: "poisoned-by-old-anchor" });
  const [first, overlapping] = await Promise.all([authority(), authority()]);
  assert.equal(first.generation, 1);
  assert.equal(overlapping, first, "overlapping calls share one evaluation");
  assert(await binding(first), "pinning a commitment is not a succession");
  // A replaced anchor.json with no succession is refused and changes nothing.
  put("anchor.json", anchor2.publicKey);
  await assert.rejects(authority(), /not reachable/);
  assert(db.get("checkpoint", "trust"));
  put(server.SUCCESSION_FILE, [await sign({
    iss: id, v: 1, deploymentId: id, generation: 1,
    previousAnchorThumbprint: await thumbprint(anchor.publicKey),
    newAnchor: anchor2.publicKey, newAnchorThumbprint: await thumbprint(anchor2.publicKey),
    nextRecoveryKey: recovery2.publicKey, nextRecoveryThumbprint: await thumbprint(recovery2.publicKey),
    minTrustVersion: 3, reason: "loss", iat: now(),
  }, recovery.privateKey, { typ: server.SUCCESSION_TYP })]);
  put(server.COMMITMENT_FILE, await commit(anchor2, recovery2, 2));
  const moved = await authority();
  assert.deepEqual([moved.generation, moved.minTrustVersion], [2, 3]);
  assert.equal(await binding(moved), undefined, "the retired anchor's versions no longer bind");
  const oldTag = await thumbprint(anchor.publicKey), newTag = await thumbprint(anchor2.publicKey);
  db.put("checkpoint", "trust", { version: 2 ** 30, digest: "x", anchor: oldTag });
  assert.equal(await binding(moved), undefined, "nor does one tagged with the retired anchor");
  db.put("checkpoint", "trust", { version: 4, digest: "y", anchor: newTag });
  assert.equal((await binding(moved)).version, 4);
  // A second process sharing the database that moved the state first is detected, not overwritten.
  const late = pinnedAuthority({ data: root, db, deploymentId: id });
  assert.equal((await late()).generation, 2);
});
