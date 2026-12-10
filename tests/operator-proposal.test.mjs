import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync, renameSync, existsSync, rmSync, symlinkSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { createHash, createPublicKey, verify as verifyNative } from "node:crypto";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { hash, keypair, now, random, verify } from "../src/crypto.mjs";
import { prepareKeyOperation, applyKeyOperation } from "../scripts/key-ops.mjs";
import { MAX_PROPOSAL_BYTES, freezeProposalBytes, loadOperatorContext, readProposal, readRegularBytes, signReviewedProposal, validateProposal } from "../scripts/operator-proposal.mjs";

const freeze = (operation) => freezeProposalBytes(Buffer.from(JSON.stringify(operation, null, 2)));
async function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "did-operator-proposal-"));
  const c = { data: join(root, "data"), secrets: join(root, "secrets"), issuer: "https://issuer.operator.test", rp: "https://rp.operator.test", wallet: "https://wallet.operator.test", noListen: true };
  const material = await setup(c), issuer = startIssuer(c);
  const enrollment = { id: crypto.randomUUID(), accountId: "synthetic-account", subject: "urn:uuid:" + crypto.randomUUID(), kind: "human", profile: "pq-strict-v1", holderThumbprint: random(), claims: { displayName: "Synthetic Operator Test" }, scopes: ["human:demo"], status: "pending" };
  issuer.db.put("enrollment", enrollment.id, enrollment);
  const operation = await issuer.prepare({ id: enrollment.id, action: "approve", validitySeconds: 3600 });
  issuer.db.close();
  t.after(() => { assert.equal(resolve(dirname(root)), resolve(tmpdir())); assert(basename(root).startsWith("did-operator-proposal-")); rmSync(root, { recursive: true, force: true }); });
  const context = await loadOperatorContext(c);
  const cli = (...args) => spawnSync(process.execPath, ["--max-old-space-size=256", "scripts/operator.mjs", ...args], { cwd: resolve("."), encoding: "utf8", env: { ...process.env, DATA_DIR: c.data, SECRETS_DIR: c.secrets, ISSUER_URL: c.issuer, RP_URL: c.rp, WALLET_URL: c.wallet }, maxBuffer: 1024 * 1024, timeout: 15000 });
  return { root, c, material, operation, context, cli };
}

test("strict enrollment schemas, times and profile policies fail before any signing-key load", async (t) => {
  const f = await fixture(t), base = f.operation, at = now();
  for (const action of ["approve", "reject", "revoke"]) await validateProposal({ ...base, action }, f.context, at);
  await validateProposal({ ...base, profile: "wallet-interop-v1", scopes: ["compat:demo"] }, f.context, at);
  await validateProposal({ ...base, credentialType: "ApprovedMachine", claims: { owner: "Synthetic Owner", purpose: "Read demo records" }, scopes: ["records:read"] }, f.context, at);
  await validateProposal({ ...base, scopes: [] }, f.context, at); // Existing prepare permits an empty, non-authorizing scope set.
  const mutations = [
    { v: 2 }, { extra: true }, { action: "enable-algorithm" }, { deploymentId: crypto.randomUUID() }, { issuer: f.c.rp },
    { configurationDigest: random() }, { configurationDigest: "bad" }, { nonce: "bad" }, { nonce: random() + "=" },
    { holderThumbprint: "bad" }, { holderThumbprint: random() + "=" }, { enrollmentId: "not-enrollment" }, { enrollmentId: [base.enrollmentId] }, { subject: "did:attacker:subject" },
    { iat: at + 1 }, { iat: 1.5 }, { iat: 0 }, { exp: at }, { exp: at - 1 }, { exp: base.iat + 121 },
    { profile: "unknown-profile" }, { credentialType: "UnknownCredential" }, { scopes: ["records:read"] }, { scopes: ["human:demo", "human:demo"] },
    { profile: "wallet-interop-v1", credentialType: "ApprovedMachine", claims: { owner: "Owner", purpose: "Purpose" }, scopes: ["compat:demo"] },
    { profile: "wallet-interop-v1", scopes: ["human:demo"] }, { claims: { displayName: "Name", extra: "claim" } }, { claims: [] },
    { claims: { displayName: "" } }, { claims: { displayName: "a".repeat(101) } }, { claims: { displayName: "misleading\u202eclaim" } },
    { validitySeconds: 59 }, { validitySeconds: 2592001 }, { validitySeconds: 3600.5 }, { assurance: "" }, { assurance: "a".repeat(1001) },
    { assurance: "hidden\nline" },
  ];
  let signingKeyLoads = 0;
  for (const changed of mutations) {
    const frozen = freeze({ ...base, ...changed });
    await assert.rejects(signReviewedProposal(frozen, f.context, frozen.reviewedFileSha512, () => { signingKeyLoads++; throw new Error("PRIVATE_KEY_LOADER_MUST_NOT_RUN"); }, at), /Operator proposal rejected/);
  }
  const frozen = freeze(base);
  for (const confirmation of [undefined, "", "0".repeat(128), frozen.reviewedFileSha512.toUpperCase()]) await assert.rejects(signReviewedProposal(frozen, f.context, confirmation, () => { signingKeyLoads++; throw new Error("PRIVATE_KEY_LOADER_MUST_NOT_RUN"); }, at), /reviewed_file_digest/);
  assert.equal(signingKeyLoads, 0);
});

test("one frozen regular-file read rejects duplicate/deep/invalid JSON and binds exact bytes", async (t) => {
  const f = await fixture(t), raw = Buffer.from(JSON.stringify(f.operation, null, 2)), snapshot = freezeProposalBytes(raw);
  const digest = createHash("sha512").update(raw).digest("hex"); raw.fill(0);
  assert.equal(snapshot.reviewedFileSha512, digest); assert.equal(snapshot.operation.action, "approve");
  assert(Object.isFrozen(snapshot) && Object.isFrozen(snapshot.operation) && Object.isFrozen(snapshot.operation.claims));
  assert.throws(() => { snapshot.operation.action = "revoke"; }, TypeError);
  const input = JSON.stringify(f.operation);
  for (const malformed of [
    input.replace('"v":1', '"v":0,"v":1'),
    input.replace('"action":"approve"', '"\\u0061ction":"revoke","action":"approve"'),
    input.replace('"displayName":"Synthetic Operator Test"', '"displayName":"Attacker","displayName":"Synthetic Operator Test"'),
    input + "{}", '{"x":' + "[".repeat(17) + "0" + "]".repeat(17) + "}",
    '{"x":"\\q"}', "{\"x\":01}", "[true,]", "{\"x\":false,}",
  ]) assert.throws(() => freezeProposalBytes(Buffer.from(malformed)), /Operator proposal rejected/);
  assert.throws(() => freezeProposalBytes(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(input)])), /invalid_json/);
  assert.throws(() => freezeProposalBytes(Buffer.from([0xc3, 0x28])), /invalid_utf8/);
  assert.throws(() => freezeProposalBytes(Buffer.alloc(MAX_PROPOSAL_BYTES + 1)), /regular_bounded_file/);
  const path = join(f.root, "proposal.json"); writeFileSync(path, input);
  const selected = readProposal(path); writeFileSync(path, JSON.stringify({ ...f.operation, action: "revoke" }));
  assert.equal(selected.operation.action, "approve"); assert.notEqual(readProposal(path).reviewedFileSha512, selected.reviewedFileSha512);
  assert.throws(() => readRegularBytes(f.root), /regular_bounded_file/);
  const link = join(f.root, "proposal-link.json");
  try { symlinkSync(path, link); assert.throws(() => readProposal(link), /regular_bounded_file/); } catch (error) { if (!["EPERM", "EACCES"].includes(error.code)) throw error; }
});

test("actual CLI review needs no private key; missing/wrong digest and existing output never sign", async (t) => {
  const f = await fixture(t), input = join(f.root, "approval.json"), output = join(f.root, "approval.jws");
  writeFileSync(input, JSON.stringify(f.operation, null, 2));
  const keyPath = join(f.c.secrets, "operator", "key.json"), unavailable = keyPath + ".unavailable"; renameSync(keyPath, unavailable);
  const review = f.cli("review", "--in", input); assert.equal(review.status, 0, review.stderr);
  const reviewed = JSON.parse(review.stdout); assert.deepEqual(reviewed.operation, f.operation);
  assert.equal(reviewed.reviewedFileSha512, readProposal(input).reviewedFileSha512);
  for (const args of [
    ["sign", "--in", input, "--out", output],
    ["sign", "--in", input, "--out", output, "--confirm-digest", "0".repeat(128)],
    ["sign", "--in", input, "--out", output, "--confirm-digest", reviewed.reviewedFileSha512, "--in", input],
  ]) { const result = f.cli(...args); assert.notEqual(result.status, 0); assert(!existsSync(output)); assert(!result.stderr.includes("ENOENT"), result.stderr); }
  writeFileSync(output, "SENTINEL");
  const collision = f.cli("sign", "--in", input, "--out", output, "--confirm-digest", reviewed.reviewedFileSha512);
  assert.notEqual(collision.status, 0); assert.match(collision.stderr, /Output already exists/); assert.equal(readFileSync(output, "utf8"), "SENTINEL");
  renameSync(unavailable, keyPath);
  const validOutput = join(f.root, "approved.jws"), signed = f.cli("sign", "--in", input, "--out", validOutput, "--confirm-digest", reviewed.reviewedFileSha512);
  assert.equal(signed.status, 0, signed.stderr); assert.equal(JSON.parse(signed.stdout).signed, true);
  const token = readFileSync(validOutput, "utf8"); assert.deepEqual(await verify(token, f.material.operator.publicKey, { typ: "operator-approval+jwt" }), f.operation);
  const [protectedHeader, payload, signature] = token.split(".");
  assert.deepEqual(JSON.parse(Buffer.from(protectedHeader, "base64url")), { alg: "ML-DSA-87", typ: "operator-approval+jwt" });
  assert(verifyNative(null, Buffer.from(protectedHeader + "." + payload), createPublicKey({ key: f.material.operator.publicKey, format: "jwk" }), Buffer.from(signature, "base64url")));
  const issuer = startIssuer(f.c); try { assert.equal((await issuer.apply(token)).status, "approved"); } finally { issuer.db.close(); }
});

test("operator key files must match the pinned public anchor before a token is returned", async (t) => {
  const f = await fixture(t), frozen = freeze(f.operation), unrelated = await keypair();
  await assert.rejects(signReviewedProposal(frozen, f.context, frozen.reviewedFileSha512, () => unrelated), /operator_public_key_mismatch/);
  await assert.rejects(signReviewedProposal(frozen, f.context, frozen.reviewedFileSha512, () => ({ publicKey: f.material.operator.publicKey, privateKey: unrelated.privateKey })), /operator_private_key_mismatch/);
  assert.equal(typeof await signReviewedProposal(frozen, f.context, frozen.reviewedFileSha512, () => f.material.operator), "string");
});

test("all existing key-operation actions retain exact reviewed CLI signing and reject additional trust changes before key load", async (t) => {
  const f = await fixture(t);
  for (const action of ["rotate", "compromise-key", "disable-algorithm"]) {
    const context = await loadOperatorContext(f.c), operation = await prepareKeyOperation(f.c, { action, ...(action === "compromise-key" ? { keyId: context.currentTrust.keys[0].id } : {}) });
    await validateProposal(operation, context);
    let keyLoads = 0;
    const changes = [
      { operationVersion: 2 }, { algorithm: "ES256" }, { subject: f.c.rp }, { previousTrustVersion: 999 },
      { proposedTrustDigest: random() }, { replacementKeyId: "unexpected" },
    ];
    const additional = structuredClone(operation.proposedTrustBundle); additional.policy.grantLifetime = 299;
    changes.push({ proposedTrustBundle: additional, proposedTrustDigest: hash(JSON.stringify(additional)) });
    if (action === "rotate") {
      changes.push({ replacementThumbprint: random() });
      const wrongPurpose = structuredClone(operation.proposedTrustBundle); wrongPurpose.keys.at(-1).purposes = ["status"];
      changes.push({ proposedTrustBundle: wrongPurpose, proposedTrustDigest: hash(JSON.stringify(wrongPurpose)) });
    }
    for (const change of changes) {
      const invalid = freeze({ ...operation, ...change });
      await assert.rejects(signReviewedProposal(invalid, context, invalid.reviewedFileSha512, () => { keyLoads++; throw new Error("PRIVATE_KEY_LOADER_MUST_NOT_RUN"); }), /Operator proposal rejected/);
    }
    assert.equal(keyLoads, 0);
    const input = join(f.root, action + ".json"), output = join(f.root, action + ".jws"); writeFileSync(input, JSON.stringify(operation, null, 2));
    const review = f.cli("review", "--in", input); assert.equal(review.status, 0, review.stderr);
    const signed = f.cli("sign", "--in", input, "--out", output, "--confirm-digest", JSON.parse(review.stdout).reviewedFileSha512); assert.equal(signed.status, 0, signed.stderr);
    assert.equal((await applyKeyOperation(f.c, readFileSync(output, "utf8"))).action, action);
  }
});
