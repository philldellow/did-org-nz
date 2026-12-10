import {
  readFileSync,
  writeFileSync,
  mkdirSync,
  renameSync,
  unlinkSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createPrivateKey, createPublicKey } from "node:crypto";
import { existsSync } from "node:fs";
import { decodeJwt } from "jose";
import {
  COMMITMENT_FILE,
  SUCCESSION_FILE,
  COMMITMENT_TYP,
  commitmentPayload,
  checkCommitment,
  pqKey,
} from "../src/authority.mjs";
import { config } from "../src/config.mjs";
import { Store } from "../src/store.mjs";
import {
  ALG,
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

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const atomicWrite = (path, value) => {
  const temporary = path + "." + random() + ".tmp";
  writeFileSync(temporary, value, { mode: 0o600, flag: "wx" });
  renameSync(temporary, path);
};
const material = (c) => ({
  deployment: readJson(join(c.data, "deployment.json")),
  anchor: publicOnly(readJson(join(c.data, "anchor.json"))),
  token: readFileSync(join(c.data, "trust.jws"), "utf8"),
});
const bundleFor = async (c, m) => {
  if (m.deployment.issuer !== c.issuer || m.deployment.rp !== c.rp)
    throw new Error(
      "Configured origins differ from the provisioned deployment",
    );
  const bundle = await verify(m.token, m.anchor, {
    typ: "trust-bundle+jwt",
    issuer: m.deployment.id,
  });
  if (
    bundle.deploymentId !== m.deployment.id ||
    bundle.issuer !== c.issuer ||
    bundle.profile !== PROFILE ||
    !Number.isSafeInteger(bundle.version) ||
    bundle.version < 1 ||
    !Array.isArray(bundle.keys) ||
    !Array.isArray(bundle.algorithms)
  )
    throw new Error("Current trust bundle is invalid");
  return bundle;
};

/** Prepare does not change active issuer material or authorise the proposed operation. */
export async function prepareKeyOperation(
  c,
  { action, keyId, algorithm = ALG } = {},
) {
  if (!["rotate", "compromise-key", "disable-algorithm"].includes(action))
    throw new Error(
      "Action must be rotate, compromise-key or disable-algorithm",
    );
  if (algorithm !== ALG)
    throw new Error(
      "Only the explicitly configured ML-DSA-87 algorithm is managed",
    );
  const m = material(c),
    current = await bundleFor(c, m),
    nonce = random(),
    time = now();
  const proposal = structuredClone(current);
  proposal.version = current.version + 1;
  proposal.iat = time;
  proposal.exp = time + 365 * 86400;
  let replacement;
  if (action === "rotate") {
    const key = await keypair();
    const kid = c.issuer + "#issuer-" + proposal.version;
    if (proposal.keys.some((k) => k.id === kid))
      throw new Error("Proposed key identifier already exists");
    replacement = { ...key, kid };
    proposal.keys.push({
      id: kid,
      publicKey: key.publicKey,
      purposes: ["credential", "status"],
      compromised: false,
    });
  } else if (action === "compromise-key") {
    if (typeof keyId !== "string" || !proposal.keys.some((k) => k.id === keyId))
      throw new Error("An existing explicit --key-id is required");
    if (proposal.keys.find((k) => k.id === keyId).compromised)
      throw new Error("Signing key is already marked compromised");
    proposal.keys = proposal.keys.map((k) =>
      k.id === keyId ? { ...k, compromised: true } : k,
    );
  } else {
    if (!proposal.algorithms.includes(algorithm))
      throw new Error("Algorithm is already disabled");
    proposal.algorithms = proposal.algorithms.filter((a) => a !== algorithm);
  }
  const payload = {
    v: 1,
    operationVersion: 1,
    deploymentId: m.deployment.id,
    issuer: c.issuer,
    profile: PROFILE,
    action,
    subject: c.issuer,
    algorithm,
    targetKeyId: keyId || null,
    replacementKeyId: replacement?.kid || null,
    replacementThumbprint: replacement
      ? await thumbprint(replacement.publicKey)
      : null,
    configurationDigest: hash(m.token),
    previousTrustVersion: current.version,
    proposedTrustDigest: hash(JSON.stringify(proposal)),
    proposedTrustBundle: proposal,
    nonce,
    iat: time,
    exp: time + 120,
  };
  if (replacement) {
    const staged = join(c.secrets, "operator", "staged");
    mkdirSync(staged, { recursive: true });
    writeFileSync(join(staged, nonce + ".json"), JSON.stringify(replacement), {
      mode: 0o600,
      flag: "wx",
    });
  }
  const db = new Store(join(c.data, "issuer.sqlite"));
  try {
    db.put("key-operation", nonce, { payload, used: false });
    db.audit("key-operation-prepared", nonce);
  } finally {
    db.close();
  }
  return payload;
}

/** Apply requires the exact prepared PQ JWS, not an account session or a classical admin token. */
export async function applyKeyOperation(c, approval) {
  const m = material(c),
    current = await bundleFor(c, m);
  const payload = await verify(approval, m.anchor, {
    typ: "operator-approval+jwt",
  });
  const db = new Store(join(c.data, "issuer.sqlite"));
  try {
    const saved = db.get("key-operation", payload.nonce);
    if (
      !saved ||
      saved.used ||
      JSON.stringify(saved.payload) !== JSON.stringify(payload)
    )
      throw new Error("Key operation is unknown, altered or already consumed");
    if (
      payload.v !== 1 ||
      payload.operationVersion !== 1 ||
      payload.deploymentId !== m.deployment.id ||
      payload.issuer !== c.issuer ||
      payload.subject !== c.issuer ||
      payload.profile !== PROFILE ||
      payload.algorithm !== ALG ||
      !Number.isSafeInteger(payload.iat) ||
      !Number.isSafeInteger(payload.exp) ||
      payload.iat > now() ||
      payload.exp <= now() ||
      payload.exp - payload.iat > 120 ||
      payload.configurationDigest !== hash(m.token) ||
      payload.previousTrustVersion !== current.version
    )
      throw new Error(
        "Key operation binding, time or configuration is no longer authorised",
      );
    if (
      !["rotate", "compromise-key", "disable-algorithm"].includes(
        payload.action,
      ) ||
      hash(JSON.stringify(payload.proposedTrustBundle)) !==
        payload.proposedTrustDigest ||
      payload.proposedTrustBundle.version !== current.version + 1
    )
      throw new Error(
        "Proposed trust change does not match the exact approved operation",
      );
    const operator = readJson(join(c.secrets, "operator", "key.json"));
    if ((await thumbprint(operator.publicKey)) !== (await thumbprint(m.anchor)))
      throw new Error(
        "Local operator key differs from the pinned trust anchor",
      );
    let replacement, stagedPath;
    if (payload.action === "rotate") {
      stagedPath = join(
        c.secrets,
        "operator",
        "staged",
        payload.nonce + ".json",
      );
      replacement = readJson(stagedPath);
      const actualPublic = createPublicKey(
        createPrivateKey({ key: replacement.privateKey, format: "jwk" }),
      ).export({ format: "jwk" });
      if (
        replacement.kid !== payload.replacementKeyId ||
        (await thumbprint(actualPublic)) !== payload.replacementThumbprint ||
        (await thumbprint(replacement.publicKey)) !==
          payload.replacementThumbprint
      )
        throw new Error(
          "Staged issuer private key does not match the approved replacement",
        );
    }
    const trustToken = await sign(
      payload.proposedTrustBundle,
      operator.privateKey,
      { typ: "trust-bundle+jwt" },
    );
    await verify(trustToken, m.anchor, {
      typ: "trust-bundle+jwt",
      issuer: m.deployment.id,
    });
    db.atomic(() => {
      const latest = db.get("key-operation", payload.nonce);
      if (!latest || latest.used)
        throw new Error("Key operation has already been consumed");
      if (
        hash(readFileSync(join(c.data, "trust.jws"), "utf8")) !==
        payload.configurationDigest
      )
        throw new Error(
          "Trust configuration changed concurrently; prepare a fresh operation",
        );
      // Publish authentication of both historical and replacement keys before changing the active signer.
      // The SQLite lock serialises CLI writers; individual rename operations are atomic, not this whole group.
      atomicWrite(join(c.data, "trust.jws"), trustToken);
      if (replacement) {
        atomicWrite(
          join(c.secrets, "issuer", "key.json"),
          JSON.stringify(replacement),
        );
        atomicWrite(
          join(c.data, "issuer-public.json"),
          JSON.stringify(replacement.publicKey),
        );
      }
      db.put("key-operation", payload.nonce, {
        ...latest,
        used: true,
        appliedAt: now(),
        appliedTrustVersion: payload.proposedTrustBundle.version,
      });
      db.audit("key-operation-applied", payload.nonce, payload.action);
    });
    if (stagedPath) unlinkSync(stagedPath);
    return {
      action: payload.action,
      trustVersion: payload.proposedTrustBundle.version,
      activeReplacementKeyId: replacement?.kid || null,
      historicalKeysPreserved: true,
      issuerReloadRequiredUnlessDynamic: true,
    };
  } finally {
    db.close();
  }
}

const RECOVERY_ACTION = "commit-recovery-anchor";
const recoveryCommitted = (c) =>
  existsSync(join(c.data, COMMITMENT_FILE)) ||
  existsSync(join(c.data, SUCCESSION_FILE));

/** Prepare names the recovery PUBLIC key only. The private key is never brought to this host. */
export async function prepareRecoveryCommitment(c, recoveryPublicKey) {
  const m = material(c),
    current = await bundleFor(c, m);
  if (recoveryCommitted(c))
    throw new Error(
      "A recovery anchor is already committed; only that recovery key can change it",
    );
  const recovery = pqKey(recoveryPublicKey),
    time = now(),
    nonce = random();
  const anchorThumbprint = await thumbprint(m.anchor),
    recoveryThumbprint = await thumbprint(recovery);
  for (const key of [
    m.anchor,
    current.verifier.publicKey,
    ...current.keys.map((k) => k.publicKey),
  ])
    if ((await thumbprint(key)) === recoveryThumbprint)
      throw new Error("Recovery key must not be a key already in use");
  const payload = {
    v: 1,
    operationVersion: 1,
    deploymentId: m.deployment.id,
    issuer: c.issuer,
    profile: PROFILE,
    action: RECOVERY_ACTION,
    subject: c.issuer,
    algorithm: ALG,
    generation: 1,
    anchorThumbprint,
    recoveryPublicKey: recovery,
    recoveryThumbprint,
    configurationDigest: hash(m.token),
    previousTrustVersion: current.version,
    nonce,
    iat: time,
    exp: time + 120,
  };
  const db = new Store(join(c.data, "issuer.sqlite"));
  try {
    db.put("key-operation", nonce, { payload, used: false });
    db.audit("recovery-commitment-prepared", nonce);
  } finally {
    db.close();
  }
  return payload;
}

/** Apply turns the exact short-lived PQ approval into the durable owner-signed commitment. */
export async function applyRecoveryCommitment(c, approval) {
  const m = material(c),
    current = await bundleFor(c, m);
  const payload = await verify(approval, m.anchor, {
    typ: "operator-approval+jwt",
  });
  const db = new Store(join(c.data, "issuer.sqlite"));
  try {
    const saved = db.get("key-operation", payload.nonce);
    if (
      !saved ||
      saved.used ||
      JSON.stringify(saved.payload) !== JSON.stringify(payload)
    )
      throw new Error(
        "Recovery commitment is unknown, altered or already consumed",
      );
    if (
      payload.v !== 1 ||
      payload.operationVersion !== 1 ||
      payload.action !== RECOVERY_ACTION ||
      payload.deploymentId !== m.deployment.id ||
      payload.issuer !== c.issuer ||
      payload.subject !== c.issuer ||
      payload.profile !== PROFILE ||
      payload.algorithm !== ALG ||
      payload.generation !== 1 ||
      !Number.isSafeInteger(payload.iat) ||
      !Number.isSafeInteger(payload.exp) ||
      payload.iat > now() ||
      payload.exp <= now() ||
      payload.exp - payload.iat > 120 ||
      payload.configurationDigest !== hash(m.token) ||
      payload.previousTrustVersion !== current.version ||
      payload.anchorThumbprint !== (await thumbprint(m.anchor))
    )
      throw new Error(
        "Recovery commitment binding, time or configuration is no longer authorised",
      );
    if (recoveryCommitted(c))
      throw new Error("A recovery anchor is already committed");
    const operator = readJson(join(c.secrets, "operator", "key.json"));
    if ((await thumbprint(operator.publicKey)) !== (await thumbprint(m.anchor)))
      throw new Error(
        "Local operator key differs from the pinned trust anchor",
      );
    const durable = await commitmentPayload({
      deploymentId: m.deployment.id,
      anchor: m.anchor,
      recoveryKey: payload.recoveryPublicKey,
      generation: 1,
    });
    if (durable.recoveryThumbprint !== payload.recoveryThumbprint)
      throw new Error("Recovery key differs from the approved thumbprint");
    const token = await sign(durable, operator.privateKey, {
      typ: COMMITMENT_TYP,
    });
    await checkCommitment(token, m.anchor, m.deployment.id);
    db.atomic(() => {
      const latest = db.get("key-operation", payload.nonce);
      if (!latest || latest.used || recoveryCommitted(c))
        throw new Error("Recovery commitment has already been consumed");
      writeFileSync(join(c.data, COMMITMENT_FILE), token, {
        mode: 0o600,
        flag: "wx",
      });
      db.put("key-operation", payload.nonce, {
        ...latest,
        used: true,
        appliedAt: now(),
      });
      db.audit("recovery-commitment-applied", payload.nonce);
    });
    return {
      action: RECOVERY_ACTION,
      generation: 1,
      recoveryThumbprint: durable.recoveryThumbprint,
      anchorThumbprint: durable.anchorThumbprint,
      published: COMMITMENT_FILE,
      trustBundleChanged: false,
    };
  } finally {
    db.close();
  }
}

async function main() {
  const [command, ...args] = process.argv.slice(2),
    flags = {};
  for (let i = 0; i < args.length; i += 2) {
    if (!args[i]?.startsWith("--") || args[i + 1] === undefined)
      throw new Error("Flags require --name value pairs");
    flags[args[i].slice(2)] = args[i + 1];
  }
  const c = config();
  if (command === "prepare") {
    if (!flags.out)
      throw new Error(
        "prepare --action rotate|compromise-key|disable-algorithm --out operation.json [--key-id issuer#key] [--algorithm ML-DSA-87]",
      );
    const operation =
      flags.action === RECOVERY_ACTION
        ? await prepareRecoveryCommitment(
            c,
            readJson(
              flags["recovery-public"] ??
                (() => {
                  throw new Error(
                    "prepare --action commit-recovery-anchor --recovery-public <public key json> --out operation.json",
                  );
                })(),
            ),
          )
        : await prepareKeyOperation(c, {
            action: flags.action,
            keyId: flags["key-id"],
            algorithm: flags.algorithm,
          });
    writeFileSync(flags.out, JSON.stringify(operation, null, 2), {
      mode: 0o600,
      flag: "wx",
    });
    console.log(
      "Exact public operation prepared in " +
        flags.out +
        ". Review within 120 seconds using scripts/operator.mjs review --in <proposal>, then operator.mjs sign with --confirm-digest <reviewedFileSha512>; finally use key-ops.mjs apply.",
    );
  } else if (command === "apply") {
    if (!flags.in) throw new Error("apply --in approval.jws");
    const approval = readFileSync(flags.in, "utf8");
    // The unverified action only selects which fully verifying handler runs.
    let action;
    try {
      action = decodeJwt(approval).action;
    } catch {
      throw new Error("Approval is not a signed object");
    }
    console.log(
      JSON.stringify(
        action === RECOVERY_ACTION
          ? await applyRecoveryCommitment(c, approval)
          : await applyKeyOperation(c, approval),
        null,
        2,
      ),
    );
  } else
    throw new Error(
      "Commands: prepare, apply. Owner-anchor replacement is authorised only by the committed recovery key: see scripts/recovery-anchor.mjs.",
    );
}
if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
)
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
