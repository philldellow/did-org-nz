// Owner-anchor recovery tooling. See docs/ANCHOR-RECOVERY.md.
//
//   generate            make a fresh ML-DSA-87 key pair for use as a recovery key or new anchor
//   prepare-succession  write the exact public succession proposal (no private key involved)
//   review-succession   validate and display a proposal with its reviewedFileSha512
//   sign-succession     sign the reviewed proposal with the committed RECOVERY private key
//   apply-succession    install the new anchor on the operator host
//
// The recovery private key should exist only on offline media. Only sign-succession reads it.
import {
  readFileSync,
  writeFileSync,
  renameSync,
  unlinkSync,
  existsSync,
  lstatSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { config } from "../src/config.mjs";
import { Store } from "../src/store.mjs";
import {
  PROFILE,
  keypair,
  publicOnly,
  thumbprint,
  sign,
  verify,
  hash,
  random,
  now,
} from "../src/crypto.mjs";
import {
  COMMITMENT_FILE,
  SUCCESSION_FILE,
  COMMITMENT_TYP,
  SUCCESSION_TYP,
  SUCCESSION_REASONS,
  MAX_GENERATIONS,
  MAX_TRUST_FLOOR,
  initialAuthority,
  advanceAuthority,
  checkSuccession,
  checkSuccessionPayload,
  commitmentPayload,
  checkCommitment,
  pqKey,
} from "../src/authority.mjs";
import { freezeProposalBytes, readRegularBytes } from "./operator-proposal.mjs";

const readJson = (path) => {
  const text = readFileSync(path, "utf8");
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("Not valid JSON: " + path.split(/[\\/]/).pop());
  }
};
/** Parses a key file without ever echoing its content in an error. */
const parseKeyFile = (path) => {
  try {
    return JSON.parse(readRegularBytes(path, 32768));
  } catch {
    throw new Error("Key file is unreadable or not valid JSON");
  }
};
const PENDING_FILE = "anchor-succession.pending.json";
const atomicWrite = (path, value) => {
  const temporary = path + "." + random() + ".tmp";
  writeFileSync(temporary, value, { mode: 0o600, flag: "wx" });
  renameSync(temporary, path);
};
const newOutput = (path) => {
  try {
    lstatSync(path);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  throw new Error("Output already exists; choose a new path");
};
/** The public key actually derived from a private JWK, so a mislabelled pair cannot pass. */
const derivedPublic = (privateJwk) =>
  publicOnly(
    createPublicKey(createPrivateKey({ key: privateJwk, format: "jwk" })).export(
      { format: "jwk" },
    ),
  );

/** Current pinned authority as this host's own public files describe it. */
export async function hostAuthority(c) {
  const deployment = readJson(join(c.data, "deployment.json"));
  if (deployment.issuer !== c.issuer || deployment.rp !== c.rp)
    throw new Error("Configured origins differ from the provisioned deployment");
  if (existsSync(join(c.data, PENDING_FILE)))
    throw new Error(
      "An anchor succession was interrupted on this host. Re-run apply-succession with the same succession and new operator key to complete it before anything else",
    );
  const anchor = pqKey(readJson(join(c.data, "anchor.json")));
  const commitmentPath = join(c.data, COMMITMENT_FILE);
  if (!existsSync(commitmentPath))
    throw new Error(
      "No recovery anchor is committed. Without one there is no authenticated anchor replacement; commit one with key-ops.mjs while the current anchor is trusted",
    );
  // anchor.json always holds the CURRENT anchor and the commitment file the CURRENT generation,
  // so earlier successions are history and are not replayed here.
  const { state } = await advanceAuthority(
    initialAuthority(anchor, deployment.id),
    { commitment: readFileSync(commitmentPath, "utf8") },
  );
  if (!state.recoveryKey)
    throw new Error("Recovery commitment does not belong to the current anchor");
  const trustToken = readFileSync(join(c.data, "trust.jws"), "utf8");
  const trust = await verify(trustToken, anchor, {
    typ: "trust-bundle+jwt",
    issuer: deployment.id,
  });
  const history = existsSync(join(c.data, SUCCESSION_FILE))
    ? readJson(join(c.data, SUCCESSION_FILE))
    : [];
  if (!Array.isArray(history) || history.length !== state.generation - 1)
    throw new Error("Succession history does not match the committed generation");
  return {
    deployment,
    state,
    trust,
    trustToken,
    history,
    commitment: readFileSync(commitmentPath, "utf8"),
  };
}

/** Keys already serving this deployment may not become the next anchor or recovery key. */
async function rejectKeysInUse(trust, payload) {
  for (const key of [trust.verifier.publicKey, ...trust.keys.map((k) => k.publicKey)]) {
    const tp = await thumbprint(key);
    if (tp === payload.newAnchorThumbprint || tp === payload.nextRecoveryThumbprint)
      throw new Error(
        "New anchor and next recovery key must not be keys already in use",
      );
  }
}

export async function prepareSuccession(
  c,
  { newAnchor, nextRecoveryKey, reason, minTrustVersion },
) {
  const { state, trust } = await hostAuthority(c);
  const floor = minTrustVersion ?? trust.version + 1;
  if (
    !Number.isSafeInteger(floor) ||
    floor <= trust.version ||
    floor > MAX_TRUST_FLOOR
  )
    throw new Error(
      "--min-trust-version must exceed the current trust version " +
        trust.version +
        " and stay at or below " +
        MAX_TRUST_FLOOR,
    );
  const payload = {
    iss: state.deploymentId,
    v: 1,
    deploymentId: state.deploymentId,
    generation: state.generation,
    previousAnchorThumbprint: await thumbprint(state.anchor),
    newAnchor: pqKey(newAnchor),
    newAnchorThumbprint: await thumbprint(pqKey(newAnchor)),
    nextRecoveryKey: pqKey(nextRecoveryKey),
    nextRecoveryThumbprint: await thumbprint(pqKey(nextRecoveryKey)),
    minTrustVersion: floor,
    reason,
    iat: now(),
  };
  await checkSuccessionPayload(payload, state);
  await rejectKeysInUse(trust, payload);
  return payload;
}

/** Signs only the exact reviewed bytes, and only with the key the commitment pinned. */
export async function signSuccession(
  frozen,
  state,
  confirmDigest,
  loadRecoveryKey,
  expected,
) {
  if (
    typeof confirmDigest !== "string" ||
    !/^[0-9a-f]{128}$/.test(confirmDigest) ||
    confirmDigest !== frozen.reviewedFileSha512
  )
    throw new Error("Reviewed file digest is required and must match");
  await checkSuccessionPayload(frozen.operation, state);
  // The proposal may have been prepared, or altered, on a compromised host. The two new keys
  // must match thumbprints the owner brings from where those keys were generated.
  if (
    typeof expected?.newAnchorThumbprint !== "string" ||
    typeof expected?.nextRecoveryThumbprint !== "string" ||
    expected.newAnchorThumbprint !== frozen.operation.newAnchorThumbprint ||
    expected.nextRecoveryThumbprint !== frozen.operation.nextRecoveryThumbprint
  )
    throw new Error(
      "Proposal does not name the independently expected new anchor and next recovery key",
    );
  const key = await loadRecoveryKey();
  const pinned = await thumbprint(state.recoveryKey);
  if (
    (await thumbprint(key.publicKey)) !== pinned ||
    (await thumbprint(derivedPublic(key.privateKey))) !== pinned
  )
    throw new Error("Supplied key is not the committed recovery key");
  const token = await sign(frozen.operation, key.privateKey, {
    typ: SUCCESSION_TYP,
  });
  const checked = await checkSuccession(token, state);
  if (JSON.stringify(checked.payload) !== JSON.stringify(frozen.operation))
    throw new Error("Signed succession differs from the reviewed proposal");
  return token;
}

/**
 * Installs an authenticated succession on the operator host.
 *
 * Several files change and a filesystem offers no transaction across them, so everything is
 * verified and signed first and recorded in a public journal; the steps are then idempotent and
 * a re-run with the same inputs completes an interrupted installation. The succession history,
 * which is what moves remote clients, is published last.
 */
export async function applySuccession(c, token, newOperator, hooks = {}) {
  const pendingPath = join(c.data, PENDING_FILE);
  const deployment = readJson(join(c.data, "deployment.json"));
  let journal;
  if (existsSync(pendingPath)) {
    journal = readJson(pendingPath);
    if (journal.token !== token)
      throw new Error(
        "A different anchor succession is pending on this host; complete that one first",
      );
  } else {
    const host = await hostAuthority(c);
    const checked = await checkSuccession(token, host.state);
    const p = checked.payload;
    await rejectKeysInUse(host.trust, p);
    if (host.history.length + 1 > MAX_GENERATIONS)
      throw new Error("Succession history limit reached");
    const time = now();
    // Issuer keys and policy are carried forward unchanged; the new anchor then reviews them
    // with the ordinary rotate/compromise-key operations. Only version and validity move here.
    const bundle = structuredClone(host.trust);
    bundle.version = Math.max(host.trust.version + 1, p.minTrustVersion);
    bundle.iat = time;
    bundle.exp = time + 365 * 86400;
    if (bundle.profile !== PROFILE || bundle.deploymentId !== deployment.id)
      throw new Error("Current trust bundle is invalid");
    journal = {
      token,
      previousAnchor: host.state.anchor,
      previousCommitment: host.commitment,
      history: host.history,
      trust: bundle,
      commitment: await commitmentPayload({
        deploymentId: deployment.id,
        anchor: checked.newAnchor,
        recoveryKey: checked.nextRecoveryKey,
        generation: host.state.generation + 1,
        at: time,
      }),
    };
  }
  // Re-derive and re-verify everything from the journal's public inputs, fresh or resumed.
  const { state } = await advanceAuthority(
    initialAuthority(journal.previousAnchor, deployment.id),
    { commitment: journal.previousCommitment },
  );
  const checked = await checkSuccession(token, state);
  const p = checked.payload;
  if (
    (await thumbprint(newOperator.publicKey)) !== p.newAnchorThumbprint ||
    (await thumbprint(derivedPublic(newOperator.privateKey))) !==
      p.newAnchorThumbprint
  )
    throw new Error("New operator key is not the anchor named by the succession");
  const trustToken = await sign(journal.trust, newOperator.privateKey, {
    typ: "trust-bundle+jwt",
  });
  const trust = await verify(trustToken, checked.newAnchor, {
    typ: "trust-bundle+jwt",
    issuer: deployment.id,
  });
  if (trust.version < p.minTrustVersion)
    throw new Error("Journalled trust bundle is below the succession floor");
  const commitment = await sign(journal.commitment, newOperator.privateKey, {
    typ: COMMITMENT_TYP,
  });
  await checkCommitment(commitment, checked.newAnchor, deployment.id);
  const history = [...journal.history, token];
  // A client pinned at the old generation must reach exactly the new state from what we publish.
  const replay = await advanceAuthority(state, { commitment, successions: history });
  if (
    replay.stranded ||
    (await thumbprint(replay.state.anchor)) !== p.newAnchorThumbprint
  )
    throw new Error("Published material would not carry pinned clients forward");

  const retired = "retired-g" + state.generation;
  const operatorKey = join(c.secrets, "operator", "key.json"),
    retiredKey = join(c.secrets, "operator", "key." + retired + ".json");
  const step = (name, action) => {
    action();
    hooks.afterStep?.(name);
  };
  if (!existsSync(pendingPath))
    atomicWrite(pendingPath, JSON.stringify(journal));
  hooks.afterStep?.("journal");
  step("operator-key", () => {
    // After a loss the old key file may simply not exist; that is not an error.
    if (existsSync(operatorKey)) {
      const present = parseKeyFile(operatorKey).publicKey;
      if (JSON.stringify(publicOnly(present)) === JSON.stringify(checked.newAnchor))
        return;
      if (existsSync(retiredKey))
        throw new Error("Retired operator key file already exists; inspect before continuing");
      renameSync(operatorKey, retiredKey);
    }
    writeFileSync(operatorKey, JSON.stringify(newOperator), {
      mode: 0o600,
      flag: "wx",
    });
  });
  step("archive", () => {
    // The retired anchor and the commitment it signed are what later proves, to anything that
    // pinned only the old anchor (the wallet installer ledger), that this succession is genuine.
    const keep = (name, current, belongsToRetired) => {
      const target = join(c.data, name);
      if (!existsSync(current) || existsSync(target)) return;
      const text = readFileSync(current, "utf8").trim();
      if (belongsToRetired(text)) atomicWrite(target, text);
    };
    keep("anchor." + retired + ".json", join(c.data, "anchor.json"), (text) =>
      JSON.stringify(publicOnly(JSON.parse(text))) !== JSON.stringify(checked.newAnchor));
    keep("recovery-commitment." + retired + ".jws", join(c.data, COMMITMENT_FILE), (text) =>
      JSON.parse(Buffer.from(text.split(".")[1], "base64url")).anchorThumbprint ===
        p.previousAnchorThumbprint);
  });
  step("trust", () => atomicWrite(join(c.data, "trust.jws"), trustToken));
  step("commitment", () => atomicWrite(join(c.data, COMMITMENT_FILE), commitment));
  step("anchor", () => {
    atomicWrite(join(c.data, "anchor.json"), JSON.stringify(checked.newAnchor));
    if (existsSync(join(c.data, "anchor-fingerprint.txt")))
      atomicWrite(join(c.data, "anchor-fingerprint.txt"), p.newAnchorThumbprint);
  });
  step("backup-head", () => {
    // Backup checkpoints signed by the retired anchor no longer establish anything.
    if (existsSync(join(c.data, "backup-head.json")))
      renameSync(
        join(c.data, "backup-head.json"),
        join(c.data, "backup-head." + retired + ".json"),
      );
  });
  step("history", () =>
    atomicWrite(join(c.data, SUCCESSION_FILE), JSON.stringify(history)),
  );
  const db = new Store(join(c.data, "issuer.sqlite"));
  try {
    db.audit("anchor-succession-applied", hash(token), p.reason);
  } finally {
    db.close();
  }
  unlinkSync(pendingPath);
  return {
    reason: p.reason,
    generation: state.generation + 1,
    previousAnchorThumbprint: p.previousAnchorThumbprint,
    newAnchorThumbprint: p.newAnchorThumbprint,
    nextRecoveryThumbprint: p.nextRecoveryThumbprint,
    trustVersion: trust.version,
    issuerKeysCarriedForwardUnreviewed: true,
    requiredNext: [
      "Restart issuer and relying-party services so they load the new anchor",
      "Review issuer keys under the new anchor: rotate, and mark any exposed key compromised",
      "Take a new backup immediately; the backup sequence restarts under the new anchor and older kept heads no longer apply",
      "Re-issue the wallet release delegation under the new anchor; installed wallets and the installer ledger still pin the retired anchor",
      "Give every client that never pinned the recovery commitment a fresh, independently delivered setup for the new anchor",
    ],
    retiredOperatorKeyFile: existsSync(retiredKey)
      ? "operator/key." + retired + ".json"
      : null,
  };
}

async function main() {
  const [action, ...args] = process.argv.slice(2),
    flags = Object.create(null);
  const allowed = {
    generate: ["out"],
    "prepare-succession": [
      "new-anchor",
      "next-recovery",
      "reason",
      "min-trust-version",
      "out",
    ],
    "review-succession": ["in"],
    "sign-succession": [
      "in",
      "recovery-key",
      "confirm-digest",
      "expect-new-anchor",
      "expect-next-recovery",
      "out",
    ],
    "apply-succession": ["in", "new-operator-key"],
  };
  if (!Object.hasOwn(allowed, action ?? ""))
    throw new Error("Commands: " + Object.keys(allowed).join(", "));
  for (let i = 0; i < args.length; i += 2) {
    const name = args[i]?.startsWith("--") ? args[i].slice(2) : null;
    if (
      name === null ||
      args[i + 1] === undefined ||
      !allowed[action].includes(name) ||
      name in flags
    )
      throw new Error("Unknown, repeated or valueless flag for " + action);
    flags[name] = args[i + 1];
  }
  const need = (...names) => {
    for (const n of names)
      if (!flags[n])
        throw new Error(
          action + " requires " + allowed[action].map((x) => "--" + x).join(" "),
        );
  };
  const print = (v) => console.log(JSON.stringify(v, null, 2));
  if (action === "generate") {
    need("out");
    newOutput(flags.out);
    newOutput(flags.out + ".public.json");
    const pair = await keypair();
    writeFileSync(flags.out, JSON.stringify(pair), { mode: 0o600, flag: "wx" });
    writeFileSync(
      flags.out + ".public.json",
      JSON.stringify(publicOnly(pair.publicKey)),
      { flag: "wx" },
    );
    print({
      privateKeyFile: flags.out,
      publicKeyFile: flags.out + ".public.json",
      thumbprint: await thumbprint(pair.publicKey),
      next: "Move the private key file to offline media that is kept apart from this host, the operator key and the backups. Record the thumbprint independently.",
    });
  } else if (action === "prepare-succession") {
    need("new-anchor", "next-recovery", "reason", "out");
    if (!SUCCESSION_REASONS.includes(flags.reason))
      throw new Error("--reason must be " + SUCCESSION_REASONS.join(", "));
    if (
      flags["min-trust-version"] !== undefined &&
      !/^[1-9][0-9]{0,14}$/.test(flags["min-trust-version"])
    )
      throw new Error("--min-trust-version must be a positive integer");
    newOutput(flags.out);
    const proposal = await prepareSuccession(config(), {
      newAnchor: readJson(flags["new-anchor"]),
      nextRecoveryKey: readJson(flags["next-recovery"]),
      reason: flags.reason,
      minTrustVersion:
        flags["min-trust-version"] === undefined
          ? undefined
          : Number(flags["min-trust-version"]),
    });
    writeFileSync(flags.out, JSON.stringify(proposal, null, 2), {
      mode: 0o600,
      flag: "wx",
    });
    console.log(
      "Public succession proposal written to " +
        flags.out +
        ". Run review-succession, then sign-succession with its exact --confirm-digest where the recovery key is held.",
    );
  } else if (action === "review-succession" || action === "sign-succession") {
    need("in");
    const frozen = freezeProposalBytes(readRegularBytes(flags.in));
    const { state } = await hostAuthority(config());
    await checkSuccessionPayload(frozen.operation, state);
    const shown = {
      operation: {
        ...frozen.operation,
        newAnchor: "(public key; compare newAnchorThumbprint with the value generate printed)",
        nextRecoveryKey:
          "(public key; compare nextRecoveryThumbprint with the value generate printed)",
      },
      pinnedRecoveryThumbprint: await thumbprint(state.recoveryKey),
      reviewedFileSha512: frozen.reviewedFileSha512,
    };
    if (action === "review-succession") return print(shown);
    need(
      "recovery-key",
      "confirm-digest",
      "expect-new-anchor",
      "expect-next-recovery",
      "out",
    );
    newOutput(flags.out);
    // Shown again on the machine that signs, before the recovery key is read.
    print(shown);
    const token = await signSuccession(
      frozen,
      state,
      flags["confirm-digest"],
      () => parseKeyFile(flags["recovery-key"]),
      {
        newAnchorThumbprint: flags["expect-new-anchor"],
        nextRecoveryThumbprint: flags["expect-next-recovery"],
      },
    );
    writeFileSync(flags.out, token, { mode: 0o600, flag: "wx" });
    print({
      signed: true,
      reviewedFileSha512: frozen.reviewedFileSha512,
      newAnchorThumbprint: frozen.operation.newAnchorThumbprint,
      output: flags.out,
    });
  } else {
    need("in", "new-operator-key");
    print(
      await applySuccession(
        config(),
        readFileSync(flags.in, "utf8").trim(),
        parseKeyFile(flags["new-operator-key"]),
      ),
    );
  }
}
if (
  process.argv[1] &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))
)
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
