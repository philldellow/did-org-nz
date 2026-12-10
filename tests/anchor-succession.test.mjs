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
import { createServer } from "node:http";
import { once } from "node:events";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { startVerifier } from "../src/verifier.mjs";
import { keypair, sign, verify, thumbprint, hash, now } from "../src/crypto.mjs";
import {
  COMMITMENT_FILE,
  SUCCESSION_FILE,
  COMMITMENT_TYP,
  SUCCESSION_TYP,
  initialAuthority,
  advanceAuthority,
  commitmentPayload,
} from "../src/authority.mjs";
import {
  prepareRecoveryCommitment,
  applyRecoveryCommitment,
  prepareKeyOperation,
  applyKeyOperation,
} from "../scripts/key-ops.mjs";
import {
  freezeProposalBytes,
  loadOperatorContext,
  signReviewedProposal,
  validateProposal,
} from "../scripts/operator-proposal.mjs";
import {
  hostAuthority,
  prepareSuccession,
  signSuccession,
  applySuccession,
} from "../scripts/recovery-anchor.mjs";
import { createBackup } from "../scripts/backup.mjs";

const fixture = async (t, extra = {}) => {
  const root = mkdtempSync(join(tmpdir(), "did-anchor-"));
  t.after(() => {
    assert(resolve(root).startsWith(resolve(tmpdir())));
    rmSync(root, { recursive: true, force: true });
  });
  const c = {
    data: join(root, "data"),
    secrets: join(root, "secrets"),
    issuer: "https://issuer.test",
    rp: "https://rp.test",
    wallet: "https://wallet.test",
    ...extra,
  };
  const keys = await setup(c);
  const operatorKey = () =>
    JSON.parse(readFileSync(join(c.secrets, "operator", "key.json")));
  const freeze = (value) => freezeProposalBytes(Buffer.from(JSON.stringify(value)));
  /** The real operator gate: schema validation, reviewed digest, then signature. */
  const operatorSign = async (operation) => {
    const frozen = freeze(operation);
    return signReviewedProposal(
      frozen,
      await loadOperatorContext(c),
      frozen.reviewedFileSha512,
      operatorKey,
    );
  };
  const commit = async (recovery) =>
    applyRecoveryCommitment(
      c,
      await operatorSign(await prepareRecoveryCommitment(c, recovery.publicKey)),
    );
  const succeed = async (recovery, newAnchor, nextRecovery, options = {}) => {
    const proposal = await prepareSuccession(c, {
      newAnchor: newAnchor.publicKey,
      nextRecoveryKey: nextRecovery.publicKey,
      reason: options.reason ?? "compromise",
      minTrustVersion: options.minTrustVersion,
    });
    const frozen = freeze(proposal);
    const token = await signSuccession(
      frozen,
      (await hostAuthority(c)).state,
      frozen.reviewedFileSha512,
      () => recovery,
      {
        newAnchorThumbprint: await thumbprint(newAnchor.publicKey),
        nextRecoveryThumbprint: await thumbprint(nextRecovery.publicKey),
      },
    );
    return { token, result: await applySuccession(c, token, newAnchor) };
  };
  const published = () => ({
    commitment: existsSync(join(c.data, COMMITMENT_FILE))
      ? readFileSync(join(c.data, COMMITMENT_FILE), "utf8")
      : undefined,
    successions: existsSync(join(c.data, SUCCESSION_FILE))
      ? JSON.parse(readFileSync(join(c.data, SUCCESSION_FILE), "utf8"))
      : [],
  });
  return { root, c, keys, operatorKey, operatorSign, commit, succeed, published, freeze };
};

test("recovery commitment needs the exact reviewed PQ operator approval, is one-time and leaves the trust bundle untouched", async (t) => {
  const f = await fixture(t);
  const recovery = await keypair();
  const trustBefore = readFileSync(join(f.c.data, "trust.jws"), "utf8");
  // No commitment: there is no authenticated replacement path at all.
  await assert.rejects(hostAuthority(f.c), /No recovery anchor is committed/);
  // The recovery key must be held apart from keys already in use.
  await assert.rejects(
    prepareRecoveryCommitment(f.c, f.keys.operator.publicKey),
    /already in use/,
  );
  await assert.rejects(
    prepareRecoveryCommitment(f.c, f.keys.issuer.publicKey),
    /already in use/,
  );
  // A private key file must never be accepted as the "public" recovery key.
  await assert.rejects(prepareRecoveryCommitment(f.c, recovery.privateKey));

  const operation = await prepareRecoveryCommitment(f.c, recovery.publicKey);
  assert(!existsSync(join(f.c.data, COMMITMENT_FILE)), "prepare publishes nothing");
  const context = await loadOperatorContext(f.c);
  await validateProposal(operation, context);
  for (const [name, altered] of [
    ["extra field", { ...operation, note: "x" }],
    ["generation", { ...operation, generation: 2 }],
    ["other anchor", { ...operation, anchorThumbprint: operation.recoveryThumbprint }],
    ["thumbprint", { ...operation, recoveryThumbprint: operation.anchorThumbprint }],
    ["anchor as recovery", { ...operation, recoveryPublicKey: f.keys.operator.publicKey, recoveryThumbprint: operation.anchorThumbprint }],
    ["lifetime", { ...operation, exp: operation.iat + 121 }],
    ["stale trust", { ...operation, previousTrustVersion: 2 }],
    ["key with extra member", { ...operation, recoveryPublicKey: { ...operation.recoveryPublicKey, kid: "x" } }],
  ])
    await assert.rejects(validateProposal(altered, context), /Operator proposal rejected/, name);
  // Wrong reviewed digest never reaches the signing key.
  let loaded = false;
  await assert.rejects(
    signReviewedProposal(f.freeze(operation), context, "0".repeat(128), () => {
      loaded = true;
      return f.operatorKey();
    }),
    /reviewed_file_digest/,
  );
  assert.equal(loaded, false);

  const attacker = await keypair();
  await assert.rejects(
    applyRecoveryCommitment(
      f.c,
      await sign(operation, attacker.privateKey, { typ: "operator-approval+jwt" }),
    ),
  );
  await assert.rejects(
    applyRecoveryCommitment(
      f.c,
      await sign(
        { ...operation, recoveryPublicKey: attacker.publicKey, recoveryThumbprint: await thumbprint(attacker.publicKey) },
        f.keys.operator.privateKey,
        { typ: "operator-approval+jwt" },
      ),
    ),
    /unknown, altered or already consumed/,
  );
  assert(!existsSync(join(f.c.data, COMMITMENT_FILE)));

  const approval = await f.operatorSign(operation);
  const applied = await applyRecoveryCommitment(f.c, approval);
  assert.equal(applied.trustBundleChanged, false);
  assert.equal(applied.recoveryThumbprint, await thumbprint(recovery.publicKey));
  assert.equal(readFileSync(join(f.c.data, "trust.jws"), "utf8"), trustBefore);
  const durable = await verify(
    readFileSync(join(f.c.data, COMMITMENT_FILE), "utf8"),
    f.keys.operator.publicKey,
    { typ: COMMITMENT_TYP, issuer: f.keys.deployment.id },
  );
  assert.equal(durable.generation, 1);
  assert.equal(durable.exp, undefined, "commitment is durable");
  assert(!JSON.stringify(durable).includes(recovery.privateKey.priv));

  // Replay, and any second commitment under the anchor alone, are refused at every layer.
  await assert.rejects(applyRecoveryCommitment(f.c, approval), /consumed|already committed/);
  const second = await keypair();
  await assert.rejects(prepareRecoveryCommitment(f.c, second.publicKey), /already committed/);
  await assert.rejects(
    validateProposal(
      { ...operation, recoveryPublicKey: second.publicKey, recoveryThumbprint: await thumbprint(second.publicKey) },
      await loadOperatorContext(f.c),
    ),
    /recovery_already_committed/,
  );
  // Ordinary key operations still work and still go through their own exact schema.
  const rotation = await prepareKeyOperation(f.c, { action: "rotate" });
  assert.equal((await applyKeyOperation(f.c, await f.operatorSign(rotation))).trustVersion, 2);
});

test("pinned clients follow only a recovery-key succession; a compromised anchor cannot replace the commitment or itself", async (t) => {
  const f = await fixture(t);
  const A = f.keys.operator,
    R1 = await keypair(),
    B = await keypair(),
    R2 = await keypair(),
    attacker = await keypair();
  const id = f.keys.deployment.id;
  const unpinnedBefore = initialAuthority(A.publicKey, id);
  await f.commit(R1);
  const pinned = (await advanceAuthority(unpinnedBefore, f.published())).state;
  assert.equal(pinned.generation, 1);
  assert.equal(await thumbprint(pinned.recoveryKey), await thumbprint(R1.publicKey));
  // Idempotent.
  assert.equal((await advanceAuthority(pinned, f.published())).changed, false);

  const succession = async (state, key, overrides = {}) =>
    sign(
      {
        iss: id,
        v: 1,
        deploymentId: id,
        generation: state.generation,
        previousAnchorThumbprint: await thumbprint(state.anchor),
        newAnchor: B.publicKey,
        newAnchorThumbprint: await thumbprint(B.publicKey),
        nextRecoveryKey: R2.publicKey,
        nextRecoveryThumbprint: await thumbprint(R2.publicKey),
        minTrustVersion: 5,
        reason: "compromise",
        iat: now(),
        ...overrides,
      },
      key,
      { typ: SUCCESSION_TYP },
    );
  const refuse = async (token, pattern, name) =>
    assert.rejects(
      advanceAuthority(pinned, { ...f.published(), successions: [token] }),
      pattern,
      name,
    );
  // The compromised owner anchor itself, or anyone else, cannot authorise a succession.
  await refuse(await succession(pinned, A.privateKey), /signature|verification/i, "old anchor");
  await refuse(await succession(pinned, attacker.privateKey), /signature|verification/i, "attacker");
  await refuse(
    await sign(JSON.parse(JSON.stringify({ iss: id, generation: 1 })), R1.privateKey, { typ: SUCCESSION_TYP }),
    /unexpected fields/,
    "minimal",
  );
  const tpA = await thumbprint(A.publicKey), tpR1 = await thumbprint(R1.publicKey);
  for (const [name, overrides, pattern] of [
    ["typ confusion", null, /typ|unexpected/i],
    ["wrong deployment", { deploymentId: "other" }, /binding/],
    ["wrong previous anchor", { previousAnchorThumbprint: await thumbprint(B.publicKey) }, /binding/],
    ["thumbprint mismatch", { newAnchorThumbprint: tpA }, /binding/],
    ["anchor reused", { newAnchor: A.publicKey, newAnchorThumbprint: tpA }, /new anchor and a new recovery key/],
    ["recovery reused", { nextRecoveryKey: R1.publicKey, nextRecoveryThumbprint: tpR1 }, /new anchor and a new recovery key/],
    ["recovery becomes anchor", { newAnchor: R1.publicKey, newAnchorThumbprint: tpR1 }, /new anchor and a new recovery key/],
    ["same key twice", { nextRecoveryKey: B.publicKey, nextRecoveryThumbprint: await thumbprint(B.publicKey) }, /new anchor and a new recovery key/],
    ["no floor", { minTrustVersion: 0 }, /binding/],
    ["reason", { reason: "convenience" }, /binding/],
    ["future", { iat: now() + 600 }, /binding/],
    ["private member", { newAnchor: { ...B.publicKey, priv: "x" } }, /unexpected members/],
    ["extra field", { note: "x" }, /unexpected fields/],
  ])
    await refuse(
      overrides === null
        ? await sign(
            JSON.parse(Buffer.from((await succession(pinned, R1.privateKey)).split(".")[1], "base64url")),
            R1.privateKey,
            { typ: COMMITMENT_TYP },
          )
        : await succession(pinned, R1.privateKey, overrides),
      pattern,
      name,
    );
  // The anchor alone cannot swap the pinned recovery key, even with a perfectly valid signature.
  const swapped = await sign(
    await commitmentPayload({ deploymentId: id, anchor: A.publicKey, recoveryKey: attacker.publicKey, generation: 1 }),
    A.privateKey,
    { typ: COMMITMENT_TYP },
  );
  await assert.rejects(
    advanceAuthority(pinned, { commitment: swapped }),
    /owner anchor alone cannot change it/,
  );
  await assert.rejects(
    advanceAuthority(pinned, {
      commitment: await sign(
        await commitmentPayload({ deploymentId: id, anchor: A.publicKey, recoveryKey: R1.publicKey, generation: 2 }),
        A.privateKey,
        { typ: COMMITMENT_TYP },
      ),
    }),
    /owner anchor alone cannot change it/,
  );
  // A commitment signed by a non-anchor key for our anchor is rejected, not ignored.
  await assert.rejects(
    advanceAuthority(unpinnedBefore, {
      commitment: await sign(
        await commitmentPayload({ deploymentId: id, anchor: A.publicKey, recoveryKey: attacker.publicKey, generation: 1 }),
        attacker.privateKey,
        { typ: COMMITMENT_TYP },
      ),
    }),
    /signature|verification/i,
  );

  // Genuine succession through the real tooling.
  const { token, result } = await f.succeed(R1, B, R2, { minTrustVersion: 5 });
  assert.equal(result.generation, 2);
  assert.equal(result.trustVersion, 5);
  const after = await advanceAuthority(pinned, f.published());
  assert.equal(after.stranded, false);
  assert.equal(await thumbprint(after.state.anchor), await thumbprint(B.publicKey));
  assert.equal(await thumbprint(after.state.recoveryKey), await thumbprint(R2.publicKey));
  assert.equal(after.state.generation, 2);
  assert.equal(after.state.minTrustVersion, 5);
  assert.deepEqual(after.state.adopted, [hash(token)]);
  // Trust is now signed by B only, at or above the floor.
  const trustToken = readFileSync(join(f.c.data, "trust.jws"), "utf8");
  assert.equal((await verify(trustToken, B.publicKey, { typ: "trust-bundle+jwt", issuer: id })).version, 5);
  await assert.rejects(verify(trustToken, A.publicKey, { typ: "trust-bundle+jwt" }));
  // Adopted state ignores replays, the retired recovery key and equivocation.
  assert.equal((await advanceAuthority(after.state, f.published())).changed, false);
  const equivocation = await succession(pinned, R1.privateKey, { newAnchor: attacker.publicKey, newAnchorThumbprint: await thumbprint(attacker.publicKey) });
  const again = await advanceAuthority(after.state, { ...f.published(), successions: [token, equivocation] });
  assert.equal(again.changed, false);
  await assert.rejects(
    advanceAuthority(after.state, {
      successions: [token, await succession(after.state, R1.privateKey, { newAnchor: attacker.publicKey, newAnchorThumbprint: await thumbprint(attacker.publicKey), nextRecoveryKey: (await keypair()).publicKey })],
    }),
    /signature|verification|binding/i,
    "retired recovery key cannot act for the next generation",
  );
  // A lower floor than the one already adopted is refused.
  const C = await keypair(), R3 = await keypair();
  await assert.rejects(
    advanceAuthority(after.state, {
      successions: [token, await succession(after.state, R2.privateKey, {
        newAnchor: C.publicKey, newAnchorThumbprint: await thumbprint(C.publicKey),
        nextRecoveryKey: R3.publicKey, nextRecoveryThumbprint: await thumbprint(R3.publicKey), minTrustVersion: 4,
      })],
    }),
    /binding/,
  );

  // A client that never pinned the commitment cannot follow: it is stranded on A and fails closed.
  const never = await advanceAuthority(unpinnedBefore, f.published());
  assert.equal(never.stranded, true);
  assert.equal(never.changed, false);
  assert.equal(await thumbprint(never.state.anchor), tpA);
  // A fresh client set up with B pins the new generation directly.
  const fresh = await advanceAuthority(initialAuthority(B.publicKey, id), f.published());
  assert.equal(fresh.state.generation, 2);
  assert.equal(fresh.stranded, false);
  assert.equal(await thumbprint(fresh.state.recoveryKey), await thumbprint(R2.publicKey));

  // No retired key returns in a later generation, and the floor is bounded.
  for (const [name, overrides] of [
    ["retired anchor returns", { newAnchor: A.publicKey, newAnchorThumbprint: tpA }],
    ["retired recovery returns", { nextRecoveryKey: R1.publicKey, nextRecoveryThumbprint: tpR1 }],
    ["unbounded floor", { minTrustVersion: 2 ** 31 + 1 }],
  ])
    await assert.rejects(
      advanceAuthority(after.state, {
        successions: [token, await succession(after.state, R2.privateKey, {
          newAnchor: C.publicKey, newAnchorThumbprint: await thumbprint(C.publicKey),
          nextRecoveryKey: R3.publicKey, nextRecoveryThumbprint: await thumbprint(R3.publicKey),
          minTrustVersion: 6, ...overrides,
        })],
      }),
      /new anchor and a new recovery key|binding/,
      name,
    );
  assert.deepEqual(after.state.retired.sort(), [tpA, tpR1].sort());
  // A signer clock slightly ahead of the client is tolerated; far ahead is not (tested above).
  const skewed = await advanceAuthority(pinned, { ...f.published(), successions: [await succession(pinned, R1.privateKey, { iat: now() + 30 })] });
  assert.equal(skewed.state.generation, 2);

  // Second generation: the gen-1 client walks the whole chain; history limits apply.
  await f.succeed(R2, C, R3, { reason: "rotation" });
  const walked = await advanceAuthority(pinned, f.published());
  assert.equal(walked.state.generation, 3);
  assert.equal(await thumbprint(walked.state.anchor), await thumbprint(C.publicKey));
  assert.equal(walked.state.adopted.length, 2);
  await assert.rejects(
    advanceAuthority(pinned, { successions: Array(17).fill(token) }),
    /too long/,
  );
  await assert.rejects(advanceAuthority({ ...pinned, recoveryKey: null }, {}), /state is invalid/);
});

test("succession tooling signs only the reviewed proposal with the committed recovery key and installs the new anchor on the host", async (t) => {
  const f = await fixture(t);
  const A = f.keys.operator,
    R1 = await keypair(),
    B = await keypair(),
    R2 = await keypair(),
    attacker = await keypair();
  await f.commit(R1);
  // A backup head from the old anchor exists and must not carry over.
  await createBackup(f.c, join(f.root, "pre.enc.json"), "s".repeat(40));
  const { state } = await hostAuthority(f.c);
  await assert.rejects(
    prepareSuccession(f.c, { newAnchor: B.publicKey, nextRecoveryKey: R2.publicKey, reason: "compromise", minTrustVersion: 1 }),
    /must exceed the current trust version/,
  );
  await assert.rejects(
    prepareSuccession(f.c, { newAnchor: A.publicKey, nextRecoveryKey: R2.publicKey, reason: "compromise" }),
    /new anchor and a new recovery key/,
  );
  // Keys already serving the deployment cannot become the next anchor or recovery key.
  await assert.rejects(
    prepareSuccession(f.c, { newAnchor: B.publicKey, nextRecoveryKey: f.keys.issuer.publicKey, reason: "compromise" }),
    /already in use/,
  );
  await assert.rejects(
    prepareSuccession(f.c, { newAnchor: f.keys.verifier.publicKey, nextRecoveryKey: R2.publicKey, reason: "compromise" }),
    /already in use/,
  );
  await assert.rejects(
    prepareSuccession(f.c, { newAnchor: B.publicKey, nextRecoveryKey: R2.publicKey, reason: "compromise", minTrustVersion: 2 ** 31 + 1 }),
    /at or below/,
  );
  const proposal = await prepareSuccession(f.c, { newAnchor: B.publicKey, nextRecoveryKey: R2.publicKey, reason: "compromise" });
  assert(!JSON.stringify(proposal).includes("priv"));
  const expected = { newAnchorThumbprint: await thumbprint(B.publicKey), nextRecoveryThumbprint: await thumbprint(R2.publicKey) };
  const frozen = f.freeze(proposal);
  let loaded = 0;
  const loader = (key) => () => {
    loaded++;
    return key;
  };
  await assert.rejects(signSuccession(frozen, state, undefined, loader(R1), expected), /digest is required/);
  await assert.rejects(signSuccession(frozen, state, "f".repeat(128), loader(R1), expected), /digest is required/);
  await assert.rejects(
    signSuccession(f.freeze({ ...proposal, minTrustVersion: 0 }), state, f.freeze({ ...proposal, minTrustVersion: 0 }).reviewedFileSha512, loader(R1), expected),
    /binding/,
  );
  // A host that swaps the new anchor inside the proposal after it was prepared: the proposal is
  // internally valid, but it is not the key the owner generated.
  const swappedProposal = f.freeze({ ...proposal, newAnchor: attacker.publicKey, newAnchorThumbprint: await thumbprint(attacker.publicKey) });
  await assert.rejects(
    signSuccession(swappedProposal, state, swappedProposal.reviewedFileSha512, loader(R1), expected),
    /independently expected/,
  );
  for (const missing of [undefined, {}, { ...expected, nextRecoveryThumbprint: expected.newAnchorThumbprint }])
    await assert.rejects(
      signSuccession(frozen, state, frozen.reviewedFileSha512, loader(R1), missing),
      /independently expected/,
    );
  assert.equal(loaded, 0, "invalid proposals never load the recovery key");
  // The owner anchor key, an unrelated key and a mislabelled pair are not the recovery key.
  for (const wrong of [A, attacker, { publicKey: R1.publicKey, privateKey: attacker.privateKey }])
    await assert.rejects(
      signSuccession(frozen, state, frozen.reviewedFileSha512, loader(wrong), expected),
      /not the committed recovery key/,
    );
  const token = await signSuccession(frozen, state, frozen.reviewedFileSha512, loader(R1), expected);

  const snapshot = () =>
    ["anchor.json", "trust.jws", COMMITMENT_FILE].map((n) => readFileSync(join(f.c.data, n), "utf8")).join("|") +
    readFileSync(join(f.c.secrets, "operator", "key.json"), "utf8");
  const before = snapshot();
  // The new operator key must be exactly the anchor the succession names.
  await assert.rejects(applySuccession(f.c, token, attacker), /not the anchor named/);
  await assert.rejects(
    applySuccession(f.c, token, { publicKey: B.publicKey, privateKey: attacker.privateKey }),
    /not the anchor named/,
  );
  // A succession forged with the compromised anchor key changes nothing.
  await assert.rejects(
    applySuccession(f.c, await sign(proposal, A.privateKey, { typ: SUCCESSION_TYP }), B),
  );
  assert.equal(snapshot(), before);
  assert(!existsSync(join(f.c.data, SUCCESSION_FILE)));

  // Interrupted installation: nothing that moves remote clients is published, every other
  // command refuses to run on the half-installed host, and the same inputs complete it.
  const pinnedClient = (await advanceAuthority(initialAuthority(A.publicKey, f.keys.deployment.id), f.published())).state;
  await assert.rejects(
    applySuccession(f.c, token, B, { afterStep: (name) => { if (name === "trust") throw new Error("power lost"); } }),
    /power lost/,
  );
  assert(!existsSync(join(f.c.data, SUCCESSION_FILE)), "history is published last");
  assert.notEqual(snapshot(), before);
  await assert.rejects(hostAuthority(f.c), /interrupted/);
  await assert.rejects(
    prepareSuccession(f.c, { newAnchor: B.publicKey, nextRecoveryKey: R2.publicKey, reason: "compromise" }),
    /interrupted/,
  );
  await assert.rejects(applySuccession(f.c, token + "x", B), /different anchor succession is pending/);
  await assert.rejects(applySuccession(f.c, token, attacker), /not the anchor named/);
  // A pinned client seeing the half-installed public files does not move and does not break.
  const during = await advanceAuthority(pinnedClient, f.published());
  assert.equal(during.changed, false);
  await assert.rejects(
    applySuccession(f.c, token, B, { afterStep: (name) => { if (name === "anchor") throw new Error("again"); } }),
    /again/,
  );

  const result = await applySuccession(f.c, token, B);
  assert(!existsSync(join(f.c.data, "anchor-succession.pending.json")));
  const completed = await advanceAuthority(pinnedClient, f.published());
  assert.equal(await thumbprint(completed.state.anchor), await thumbprint(B.publicKey));
  assert.equal(result.issuerKeysCarriedForwardUnreviewed, true);
  assert.equal(result.trustVersion, 2);
  assert.equal(
    await thumbprint(JSON.parse(readFileSync(join(f.c.data, "anchor.json")))),
    await thumbprint(B.publicKey),
  );
  assert.deepEqual(JSON.parse(readFileSync(join(f.c.data, SUCCESSION_FILE))), [token]);
  assert.equal(
    JSON.parse(readFileSync(join(f.c.secrets, "operator", "key.json"))).privateKey.priv,
    B.privateKey.priv,
  );
  assert(existsSync(join(f.c.secrets, "operator", "key.retired-g1.json")));
  assert(!existsSync(join(f.c.data, "backup-head.json")));
  assert(existsSync(join(f.c.data, "backup-head.retired-g1.json")));
  // The retired anchor and its commitment are archived (surviving two interruptions): together
  // with the history they are the evidence an anchor-only pin (installer ledger) needs.
  const retiredAnchor = JSON.parse(readFileSync(join(f.c.data, "anchor.retired-g1.json"), "utf8"));
  assert.equal(await thumbprint(retiredAnchor), await thumbprint(A.publicKey));
  const archived = await advanceAuthority(initialAuthority(retiredAnchor, f.keys.deployment.id), {
    commitment: readFileSync(join(f.c.data, "recovery-commitment.retired-g1.jws"), "utf8"),
    successions: JSON.parse(readFileSync(join(f.c.data, SUCCESSION_FILE))),
  });
  assert.equal(archived.stranded, false);
  assert.equal(await thumbprint(archived.state.anchor), await thumbprint(B.publicKey));
  // The same succession cannot be applied twice, and the retired recovery key is finished.
  await assert.rejects(applySuccession(f.c, token, B));
  const next = await hostAuthority(f.c);
  assert.equal(next.state.generation, 2);
  const C = await keypair(), R3 = await keypair();
  const proposal2 = f.freeze(await prepareSuccession(f.c, { newAnchor: C.publicKey, nextRecoveryKey: R3.publicKey, reason: "loss" }));
  const expected2 = { newAnchorThumbprint: await thumbprint(C.publicKey), nextRecoveryThumbprint: await thumbprint(R3.publicKey) };
  await assert.rejects(
    signSuccession(proposal2, next.state, proposal2.reviewedFileSha512, () => R1, expected2),
    /not the committed recovery key/,
  );
  // The new anchor is the operator authority from here on: old-anchor approvals are dead...
  const rotation = await prepareKeyOperation(f.c, { action: "rotate" });
  await assert.rejects(
    applyKeyOperation(f.c, await sign(rotation, A.privateKey, { typ: "operator-approval+jwt" })),
  );
  // ...the real operator gate now signs with B, and backups restart under the new anchor.
  assert.equal((await applyKeyOperation(f.c, await f.operatorSign(rotation))).trustVersion, 3);
  const backup = await createBackup(f.c, join(f.root, "post.enc.json"), "s".repeat(40));
  assert.equal(backup.sequence, 1);
  assert.equal(backup.head.anchorThumbprint, await thumbprint(B.publicKey));

  // Loss: the old operator key file is simply gone. Succession still installs.
  const { unlinkSync } = await import("node:fs");
  unlinkSync(join(f.c.secrets, "operator", "key.json"));
  const lost = f.freeze(await prepareSuccession(f.c, { newAnchor: C.publicKey, nextRecoveryKey: R3.publicKey, reason: "loss" }));
  const lossToken = await signSuccession(lost, (await hostAuthority(f.c)).state, lost.reviewedFileSha512, () => R2, expected2);
  const recovered = await applySuccession(f.c, lossToken, C);
  assert.equal(recovered.generation, 3);
  assert.equal(recovered.retiredOperatorKeyFile, null);
  assert.equal(
    await thumbprint(JSON.parse(readFileSync(join(f.c.secrets, "operator", "key.json"))).publicKey),
    await thumbprint(C.publicKey),
  );
  const walked = await advanceAuthority(pinnedClient, f.published());
  assert.equal(walked.state.generation, 3);
  assert.equal(await thumbprint(walked.state.anchor), await thumbprint(C.publicKey));
});

test("relying party pins the anchor in its own database and machine clients follow or strand over HTTP", async (t) => {
  // A static publisher stands in for the issuer's public endpoints so the configured issuer
  // origin equals the URL the machine client really fetches.
  let dataDir;
  const server = createServer((req, res) => {
    const name = { "/trust.jws": "trust.jws", "/recovery-commitment.jws": COMMITMENT_FILE, "/anchor-succession.json": SUCCESSION_FILE }[req.url];
    if (!name || !existsSync(join(dataDir, name))) return res.writeHead(404).end("{}");
    res.writeHead(200).end(readFileSync(join(dataDir, name)));
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = "http://127.0.0.1:" + server.address().port;
  const f = await fixture(t, { issuer: origin, issuerInternal: origin, rpPort: 0, host: "127.0.0.1" });
  dataDir = f.c.data;
  const rp = startVerifier(f.c);
  await once(rp.server, "listening");
  t.after(async () => {
    await new Promise((r) => rp.server.close(r));
    rp.db.close();
    await new Promise((r) => server.close(r));
  });
  const A = f.keys.operator, R1 = await keypair(), B = await keypair(), R2 = await keypair();
  // Asynchronous child: the publisher above lives in this process and must keep answering.
  const machine = (state, ...args) =>
    new Promise((done) =>
      execFile(
        process.execPath,
        [fileURLToPath(new URL("../scripts/machine.mjs", import.meta.url)), ...args, "--issuer", origin, "--rp", f.c.rp, "--state", state],
        { encoding: "utf8" },
        (error, stdout, stderr) => done({ status: error ? (error.code ?? 1) : 0, stdout, stderr }),
      ),
    );
  const anchorA = join(f.root, "anchor-a.json");
  writeFileSync(anchorA, JSON.stringify(A.publicKey));
  const early = join(f.root, "early.json"), late = join(f.root, "late.json");
  for (const s of [early, late]) assert.equal((await machine(s, "keygen", "--anchor", anchorA)).status, 0);
  const report = (r) => {
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout.trim().split("\n").pop());
  };
  // "late" learns the deployment but is last online BEFORE the commitment exists.
  assert.equal(report(await machine(late, "trust")).recoveryKeyPinned, false);
  assert.equal(report(await machine(late, "trust")).authorityGeneration, 0);
  assert.equal((await rp.trust()).version, 1);
  assert.equal(rp.db.get("authority", "pinned").generation, 0);

  await f.commit(R1);
  await machine(early, "trust");
  const pinnedEarly = report(await machine(early, "trust"));
  assert.equal(pinnedEarly.recoveryKeyPinned, true);
  assert.equal(pinnedEarly.authorityGeneration, 1);
  await rp.trust();
  assert.equal(rp.db.get("authority", "pinned").generation, 1);

  // Host anchor file replaced WITHOUT a succession (attacker or operator mistake): refused.
  const real = readFileSync(join(f.c.data, "anchor.json"), "utf8");
  const realTrust = readFileSync(join(f.c.data, "trust.jws"), "utf8");
  const rogue = await keypair();
  const bundle = await verify(realTrust, A.publicKey, { typ: "trust-bundle+jwt" });
  writeFileSync(join(f.c.data, "anchor.json"), JSON.stringify(rogue.publicKey));
  writeFileSync(join(f.c.data, "trust.jws"), await sign({ ...bundle, version: 9 }, rogue.privateKey, { typ: "trust-bundle+jwt" }));
  await assert.rejects(rp.trust(), /not reachable from the pinned authority/);
  assert.notEqual((await machine(early, "trust")).status, 0);
  writeFileSync(join(f.c.data, "anchor.json"), real);
  writeFileSync(join(f.c.data, "trust.jws"), realTrust);
  assert.equal((await rp.trust()).version, 1);

  // Before the succession reaches anyone, the holder of the compromised anchor shows both pinned
  // clients a bundle at the highest representable version. Those checkpoints belong to A and
  // must not bind B, or the retired key could block the succession for ever.
  writeFileSync(join(f.c.data, "trust.jws"), await sign({ ...bundle, version: Number.MAX_SAFE_INTEGER, iat: now(), exp: now() + 600 }, A.privateKey, { typ: "trust-bundle+jwt" }));
  assert.equal((await rp.trust()).version, Number.MAX_SAFE_INTEGER);
  assert.equal(report(await machine(early, "trust")).trustVersion, Number.MAX_SAFE_INTEGER);
  writeFileSync(join(f.c.data, "trust.jws"), realTrust);
  await assert.rejects(rp.trust(), /rollback/, "while A is still the anchor its own checkpoint holds");
  assert.notEqual((await machine(early, "trust")).status, 0);
  // A non-integer "version" is refused outright by the machine client.
  writeFileSync(join(f.c.data, "trust.jws"), await sign({ ...bundle, version: 1e300, iat: now(), exp: now() + 600 }, A.privateKey, { typ: "trust-bundle+jwt" }));
  assert.notEqual((await machine(early, "trust")).status, 0);
  writeFileSync(join(f.c.data, "trust.jws"), realTrust);

  await f.succeed(R1, B, R2, { minTrustVersion: 4 });
  // Relying party and the pinned machine move to B through the recovery signature alone.
  assert.equal((await rp.trust()).version, 4);
  const rpPinned = rp.db.get("authority", "pinned");
  assert.equal(rpPinned.generation, 2);
  assert.equal(await thumbprint(rpPinned.anchor), await thumbprint(B.publicKey));
  const followed = report(await machine(early, "trust"));
  assert.equal(followed.anchorThumbprint, await thumbprint(B.publicKey));
  assert.equal(followed.authorityGeneration, 2);
  assert.equal(followed.trustVersion, 4);
  // The machine that never pinned the commitment is stranded on A and fails closed.
  const stranded = await machine(late, "trust");
  assert.notEqual(stranded.status, 0);
  assert.equal(
    await thumbprint(JSON.parse(readFileSync(late)).anchor),
    await thumbprint(A.publicKey),
  );
  // The compromised anchor publishing a "newer" bundle no longer moves anyone who adopted B.
  const current = readFileSync(join(f.c.data, "trust.jws"), "utf8");
  writeFileSync(join(f.c.data, "trust.jws"), await sign({ ...bundle, version: 50, iat: now(), exp: now() + 600 }, A.privateKey, { typ: "trust-bundle+jwt" }));
  await assert.rejects(rp.trust());
  assert.notEqual((await machine(early, "trust")).status, 0);
  writeFileSync(join(f.c.data, "trust.jws"), current);
  assert.equal(report(await machine(early, "trust")).trustVersion, 4);
  // A B-signed bundle below the succession floor is refused by the adopted machine.
  const lowB = await sign({ ...bundle, version: 3, iat: now(), exp: now() + 600 }, B.privateKey, { typ: "trust-bundle+jwt" });
  writeFileSync(join(f.c.data, "trust.jws"), lowB);
  const low = await machine(early, "trust");
  assert.notEqual(low.status, 0);
  assert.match(low.stderr, /rollback|predates/);
  writeFileSync(join(f.c.data, "trust.jws"), current);
});

test("issuer publishes continuity material only when it exists", async (t) => {
  const f = await fixture(t, { issuerPort: 0, host: "127.0.0.1", cookieSecure: true });
  const issuer = startIssuer(f.c);
  await once(issuer.server, "listening");
  t.after(async () => {
    await new Promise((r) => issuer.server.close(r));
    issuer.db.close();
  });
  const base = "http://127.0.0.1:" + issuer.server.address().port;
  assert.equal((await fetch(base + "/recovery-commitment.jws")).status, 404);
  assert.equal((await fetch(base + "/anchor-succession.json")).status, 404);
  const R1 = await keypair(), B = await keypair(), R2 = await keypair();
  await f.commit(R1);
  const served = await fetch(base + "/recovery-commitment.jws");
  assert.equal(served.status, 200);
  assert.equal(await served.text(), readFileSync(join(f.c.data, COMMITMENT_FILE), "utf8"));
  const { token } = await f.succeed(R1, B, R2);
  assert.deepEqual(await (await fetch(base + "/anchor-succession.json")).json(), [token]);
  for (const path of ["/recovery-commitment.jws", "/anchor-succession.json", "/trust.jws"]) {
    const body = await (await fetch(base + path)).text();
    for (const secret of [R1, B, R2, f.keys.operator]) assert(!body.includes(secret.privateKey.priv));
  }
});

test("operator CLIs carry commitment and succession end to end through review and exact-digest signing", async (t) => {
  const f = await fixture(t);
  const { spawnSync } = await import("node:child_process");
  const env = {
    ...process.env,
    DATA_DIR: f.c.data,
    SECRETS_DIR: f.c.secrets,
    ISSUER_URL: f.c.issuer,
    RP_URL: f.c.rp,
    WALLET_URL: f.c.wallet,
  };
  const transcript = [];
  const run = (script, ...args) => {
    const r = spawnSync(
      process.execPath,
      [fileURLToPath(new URL("../scripts/" + script, import.meta.url)), ...args],
      { encoding: "utf8", env },
    );
    transcript.push(r.stdout, r.stderr);
    return r;
  };
  const ok = (r) => {
    assert.equal(r.status, 0, r.stderr);
    return r.stdout;
  };
  // Last top-level JSON object printed (sign-succession prints the operation, then the result).
  const json = (r) => {
    const out = ok(r).trimEnd();
    for (let i = out.lastIndexOf("\n{"); ; i = out.lastIndexOf("\n{", i - 1)) {
      try {
        return JSON.parse(out.slice(i + 1));
      } catch {
        if (i < 0) throw new Error("no JSON in output");
      }
    }
  };
  const p = (name) => join(f.root, name);
  const r1 = json(run("recovery-anchor.mjs", "generate", "--out", p("r1.json")));
  assert.notEqual(run("recovery-anchor.mjs", "generate", "--out", p("r1.json")).status, 0, "never overwrites a key");
  // Before any commitment a succession cannot even be proposed.
  const b = json(run("recovery-anchor.mjs", "generate", "--out", p("b.json")));
  const r2 = json(run("recovery-anchor.mjs", "generate", "--out", p("r2.json")));
  const early = run("recovery-anchor.mjs", "prepare-succession", "--new-anchor", p("b.json.public.json"), "--next-recovery", p("r2.json.public.json"), "--reason", "loss", "--out", p("early.json"));
  assert.notEqual(early.status, 0);
  assert.match(early.stderr, /No recovery anchor is committed/);

  assert.notEqual(run("key-ops.mjs", "prepare", "--action", "commit-recovery-anchor", "--out", p("x.json")).status, 0);
  ok(run("key-ops.mjs", "prepare", "--action", "commit-recovery-anchor", "--recovery-public", p("r1.json.public.json"), "--out", p("commit.json")));
  const review = json(run("operator.mjs", "review", "--in", p("commit.json")));
  assert.equal(review.operation.action, "commit-recovery-anchor");
  assert.equal(review.operation.recoveryThumbprint, r1.thumbprint);
  assert.notEqual(run("operator.mjs", "sign", "--in", p("commit.json"), "--out", p("bad.jws"), "--confirm-digest", "0".repeat(128)).status, 0);
  assert(!existsSync(p("bad.jws")));
  ok(run("operator.mjs", "sign", "--in", p("commit.json"), "--out", p("commit.jws"), "--confirm-digest", review.reviewedFileSha512));
  const applied = json(run("key-ops.mjs", "apply", "--in", p("commit.jws")));
  assert.equal(applied.recoveryThumbprint, r1.thumbprint);
  assert.notEqual(run("key-ops.mjs", "apply", "--in", p("commit.jws")).status, 0);

  ok(run("recovery-anchor.mjs", "prepare-succession", "--new-anchor", p("b.json.public.json"), "--next-recovery", p("r2.json.public.json"), "--reason", "compromise", "--min-trust-version", "7", "--out", p("succession.json")));
  const reviewed = json(run("recovery-anchor.mjs", "review-succession", "--in", p("succession.json")));
  assert.equal(reviewed.pinnedRecoveryThumbprint, r1.thumbprint);
  assert.equal(reviewed.operation.minTrustVersion, 7);
  for (const [key, digest] of [[p("r1.json"), "0".repeat(128)], [p("r2.json"), reviewed.reviewedFileSha512], [join(f.c.secrets, "operator", "key.json"), reviewed.reviewedFileSha512]]) {
    assert.notEqual(run("recovery-anchor.mjs", "sign-succession", "--in", p("succession.json"), "--recovery-key", key, "--confirm-digest", digest, "--expect-new-anchor", b.thumbprint, "--expect-next-recovery", r2.thumbprint, "--out", p("no.jws")).status, 0);
    assert(!existsSync(p("no.jws")));
  }
  // Without, or with the wrong, independently held thumbprints nothing is signed.
  for (const extra of [[], ["--expect-new-anchor", r2.thumbprint, "--expect-next-recovery", b.thumbprint]]) {
    assert.notEqual(run("recovery-anchor.mjs", "sign-succession", "--in", p("succession.json"), "--recovery-key", p("r1.json"), "--confirm-digest", reviewed.reviewedFileSha512, ...extra, "--out", p("no.jws")).status, 0);
    assert(!existsSync(p("no.jws")));
  }
  // A key file that is not JSON is reported without echoing it.
  writeFileSync(p("garbage.json"), "SECRETSECRETSECRET not json");
  const garbage = run("recovery-anchor.mjs", "sign-succession", "--in", p("succession.json"), "--recovery-key", p("garbage.json"), "--confirm-digest", reviewed.reviewedFileSha512, "--expect-new-anchor", b.thumbprint, "--expect-next-recovery", r2.thumbprint, "--out", p("no.jws"));
  assert.notEqual(garbage.status, 0);
  assert.doesNotMatch(garbage.stderr + garbage.stdout, /SECRETSECRET/);
  const signed = json(run("recovery-anchor.mjs", "sign-succession", "--in", p("succession.json"), "--recovery-key", p("r1.json"), "--confirm-digest", reviewed.reviewedFileSha512, "--expect-new-anchor", b.thumbprint, "--expect-next-recovery", r2.thumbprint, "--out", p("succession.jws")));
  assert.equal(signed.newAnchorThumbprint, b.thumbprint);
  assert.notEqual(run("recovery-anchor.mjs", "apply-succession", "--in", p("succession.jws"), "--new-operator-key", p("r2.json")).status, 0);
  const result = json(run("recovery-anchor.mjs", "apply-succession", "--in", p("succession.jws"), "--new-operator-key", p("b.json")));
  assert.equal(result.trustVersion, 7);
  assert.equal(result.generation, 2);
  assert.equal(result.requiredNext.length, 5);
  assert.notEqual(run("recovery-anchor.mjs", "apply-succession", "--in", p("succession.jws"), "--new-operator-key", p("b.json")).status, 0);
  assert.notEqual(run("recovery-anchor.mjs", "apply-succession", "--in", p("succession.jws"), "--bogus", "1").status, 0);
  // No command ever prints private key material.
  const all = transcript.join("\n");
  for (const name of ["r1.json", "r2.json", "b.json"])
    assert(!all.includes(JSON.parse(readFileSync(p(name))).privateKey.priv.slice(0, 40)));
  assert(!all.includes(f.keys.operator.privateKey.priv.slice(0, 40)));
});
