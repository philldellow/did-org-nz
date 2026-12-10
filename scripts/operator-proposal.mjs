import {
  closeSync, constants, fstatSync, lstatSync, openSync, readSync,
} from "node:fs";
import { join } from "node:path";
import { COMMITMENT_FILE, SUCCESSION_FILE } from "../src/authority.mjs";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { calculateJwkThumbprint } from "jose";
import { ALG, PROFILE, hash, now, publicOnly, sign, verify } from "../src/crypto.mjs";
import { VISITOR_ACTION, VISITOR_FIELDS, VISITOR_POLICY_TYP, VISITOR_SCOPE, VISITOR_TYPE, visitorPolicyShape } from "../src/visitor.mjs";

export const MAX_PROPOSAL_BYTES = 131072;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ENROLLMENT_FIELDS = "v,deploymentId,issuer,action,profile,enrollmentId,subject,holderThumbprint,credentialType,claims,scopes,assurance,validitySeconds,configurationDigest,nonce,iat,exp";
const KEY_FIELDS = "v,operationVersion,deploymentId,issuer,profile,action,subject,algorithm,targetKeyId,replacementKeyId,replacementThumbprint,configurationDigest,previousTrustVersion,proposedTrustDigest,proposedTrustBundle,nonce,iat,exp";
const KEY_ACTIONS = ["rotate", "compromise-key", "disable-algorithm"];
// Commits the offline recovery public key that may later authorise replacing this owner anchor.
// It changes no trust bundle field; it is the one-time start of anchor continuity.
const RECOVERY_ACTION = "commit-recovery-anchor";
const RECOVERY_FIELDS = "v,operationVersion,deploymentId,issuer,profile,action,subject,algorithm,generation,anchorThumbprint,recoveryPublicKey,recoveryThumbprint,configurationDigest,previousTrustVersion,nonce,iat,exp";
const present = (path) => { try { lstatSync(path); return true; } catch (error) { if (error.code === "ENOENT") return false; throw error; } };
const fail = (code) => { throw new Error("Operator proposal rejected: " + code); };
const require = (okay, code) => { if (!okay) fail(code); };
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
function fields(value, names, code) {
  require(object(value), code);
  const expected = names.split(",").sort(), actual = Object.keys(value).sort();
  require(actual.length === expected.length && actual.every((key, i) => key === expected[i]), code);
}
function text(value, maximum, code) {
  require(typeof value === "string" && value.length > 0 && value.length <= maximum && !/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/u.test(value), code);
}
function integer(value, minimum, maximum, code) { require(Number.isSafeInteger(value) && value >= minimum && value <= maximum, code); }
function b64(value, size, code) {
  require(typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value), code);
  const decoded = Buffer.from(value, "base64url");
  require(decoded.length === size && decoded.toString("base64url") === value, code);
}
const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
function deepFreeze(value) {
  if (value && typeof value === "object") { for (const child of Object.values(value)) deepFreeze(child); Object.freeze(value); }
  return value;
}

/** Bound JSON grammar/uniqueness before JSON.parse can discard duplicate fields. */
function uniqueJson(text) {
  let offset = 0;
  const white = () => { while (/[\x20\x09\x0a\x0d]/.test(text[offset] || "x")) offset++; };
  const string = () => {
    const start = offset++; let escape = false;
    while (offset < text.length) {
      const c = text[offset++];
      if (!escape && c === '"') { try { return JSON.parse(text.slice(start, offset)); } catch { fail("invalid_json"); } }
      if (!escape && c === "\\") escape = true; else escape = false;
    }
    fail("invalid_json");
  };
  const value = (depth) => {
    require(depth <= 16, "json_depth"); white(); const c = text[offset];
    if (c === "{") {
      offset++; white(); const keys = new Set(); if (text[offset] === "}") { offset++; return; }
      for (;;) {
        require(text[offset] === '"', "invalid_json"); const key = string();
        require(!keys.has(key) && keys.size < 256, "duplicate_or_excess_json_field"); keys.add(key); white();
        require(text[offset++] === ":", "invalid_json"); value(depth + 1); white();
        const end = text[offset++]; if (end === "}") return; require(end === ",", "invalid_json"); white();
      }
    }
    if (c === "[") {
      offset++; white(); if (text[offset] === "]") { offset++; return; }
      for (let count = 0; ; count++) {
        require(count < 256, "json_array_size"); value(depth + 1); white();
        const end = text[offset++]; if (end === "]") return; require(end === ",", "invalid_json");
      }
    }
    if (c === '"') { string(); return; }
    const literal = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(offset));
    require(!!literal, "invalid_json"); offset += literal[0].length;
  };
  value(0); white(); require(offset === text.length, "invalid_json");
  try { return JSON.parse(text); } catch { fail("invalid_json"); }
}

/** One fd-bound bounded regular-file read. No later reopen supplies signing bytes. */
export function readRegularBytes(path, limit = MAX_PROPOSAL_BYTES) {
  const before = lstatSync(path);
  require(before.isFile() && !before.isSymbolicLink() && before.size > 0 && before.size <= limit, "regular_bounded_file_required");
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
    const selected = fstatSync(fd);
    require(selected.isFile() && selected.dev === before.dev && selected.ino === before.ino && selected.size === before.size, "input_file_changed");
    const bytes = Buffer.alloc(limit + 1); let length = 0;
    while (length <= limit) { const count = readSync(fd, bytes, length, bytes.length - length, null); if (count === 0) break; length += count; }
    require(length > 0 && length <= limit, "regular_bounded_file_required");
    const after = fstatSync(fd);
    require(after.size === selected.size && after.mtimeMs === selected.mtimeMs && after.ctimeMs === selected.ctimeMs && length === selected.size, "input_file_changed");
    return Buffer.from(bytes.subarray(0, length));
  } finally { if (fd !== undefined) closeSync(fd); }
}
export function freezeProposalBytes(input) {
  const bytes = Buffer.from(input);
  require(bytes.length > 0 && bytes.length <= MAX_PROPOSAL_BYTES, "regular_bounded_file_required");
  require(!(bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf), "invalid_json");
  let decoded; try { decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { fail("invalid_utf8"); }
  require(!decoded.startsWith("\ufeff"), "invalid_json");
  return deepFreeze({ operation: uniqueJson(decoded), reviewedFileSha512: createHash("sha512").update(bytes).digest("hex") });
}
export const readProposal = (path) => freezeProposalBytes(readRegularBytes(path));
function pqPublic(key) {
  require(object(key) && Object.keys(key).every((name) => ["kty", "alg", "pub", "kid", "use", "key_ops"].includes(name)), "pq_public_key");
  const value = publicOnly(key); b64(value.pub, 2592, "pq_public_key"); return value;
}
function trustBundle(bundle, context, at) {
  fields(bundle, "iss,deploymentId,version,iat,exp,issuer,profile,algorithms,keys,verifier,policy", "trust_bundle_schema");
  require(bundle.iss === context.deploymentId && bundle.deploymentId === context.deploymentId && bundle.issuer === context.issuer && bundle.profile === PROFILE, "trust_bundle_binding");
  integer(bundle.version, 1, Number.MAX_SAFE_INTEGER - 1, "trust_version"); integer(bundle.iat, 1, at, "trust_iat"); integer(bundle.exp, at + 1, Number.MAX_SAFE_INTEGER, "trust_exp");
  require(bundle.exp - bundle.iat <= 365 * 86400 && Array.isArray(bundle.algorithms) && (equal(bundle.algorithms, []) || equal(bundle.algorithms, [ALG])), "trust_algorithm_or_time");
  require(Array.isArray(bundle.keys) && bundle.keys.length >= 1 && bundle.keys.length <= 128, "trust_keys");
  const ids = new Set();
  for (const key of bundle.keys) {
    fields(key, "id,publicKey,purposes,compromised", "trust_key_schema"); text(key.id, 2048, "trust_key_id");
    require(key.id.startsWith(context.issuer + "#") && !ids.has(key.id) && typeof key.compromised === "boolean" && equal(key.purposes, ["credential", "status"]), "trust_key_purpose");
    ids.add(key.id); pqPublic(key.publicKey);
  }
  fields(bundle.verifier, "id,publicKey", "trust_verifier_schema"); require(bundle.verifier.id === context.rp, "trust_verifier_binding"); pqPublic(bundle.verifier.publicKey);
  fields(bundle.policy, "credentialTypes,maxStatusAge,grantLifetime,transactionLifetime", "trust_policy_schema");
  require(Array.isArray(bundle.policy.credentialTypes) && bundle.policy.credentialTypes.length >= 1 && new Set(bundle.policy.credentialTypes).size === bundle.policy.credentialTypes.length && bundle.policy.credentialTypes.every((x) => ["ApprovedPerson", "ApprovedMachine"].includes(x)), "trust_credential_types");
  integer(bundle.policy.maxStatusAge, 1, 60, "trust_status_age"); integer(bundle.policy.grantLifetime, 1, 300, "trust_grant_lifetime"); integer(bundle.policy.transactionLifetime, 1, 120, "trust_transaction_lifetime");
}

/** Public-only local context; no signing-key file is read by review or validation. */
export async function loadOperatorContext(c, at = now()) {
  const deployment = uniqueJson(new TextDecoder("utf-8", { fatal: true }).decode(readRegularBytes(join(c.data, "deployment.json"), 16384)));
  require(UUID.test(deployment.id) && deployment.issuer === c.issuer && deployment.rp === c.rp, "configured_deployment_mismatch");
  const anchor = pqPublic(uniqueJson(new TextDecoder("utf-8", { fatal: true }).decode(readRegularBytes(join(c.data, "anchor.json"), 16384))));
  const raw = new TextDecoder("utf-8", { fatal: true }).decode(readRegularBytes(join(c.data, "trust.jws")));
  const currentTrust = await verify(raw, anchor, { typ: "trust-bundle+jwt", issuer: deployment.id });
  const recoveryCommitted = present(join(c.data, COMMITMENT_FILE)) || present(join(c.data, SUCCESSION_FILE));
  const context = { deploymentId: deployment.id, issuer: c.issuer, rp: c.rp, anchor, configurationDigest: hash(raw), currentTrust, recoveryCommitted };
  trustBundle(currentTrust, context, at); return deepFreeze(context);
}

/** Pure schema/binding/time validation shared by review and signing. */
export async function validateProposal(operation, context, at = now()) {
  require(Number.isSafeInteger(at) && at > 0 && object(context), "validation_context");
  const keyOperation = KEY_ACTIONS.includes(operation?.action), recoveryOperation = operation?.action === RECOVERY_ACTION, visitorOperation = operation?.action === VISITOR_ACTION;
  fields(operation, keyOperation ? KEY_FIELDS : recoveryOperation ? RECOVERY_FIELDS : visitorOperation ? VISITOR_FIELDS : ENROLLMENT_FIELDS, "operation_schema");
  require(operation.v === 1 && operation.deploymentId === context.deploymentId && UUID.test(operation.deploymentId) && operation.issuer === context.issuer && operation.configurationDigest === context.configurationDigest, "deployment_or_configuration_binding");
  b64(operation.configurationDigest, 32, "configuration_digest"); b64(operation.nonce, 32, "nonce");
  integer(operation.iat, 1, at, "operation_iat"); integer(operation.exp, at + 1, Number.MAX_SAFE_INTEGER, "operation_exp");
  // Every other operation is applied within two minutes. A visitor policy is a standing
  // authority: its expiry is how long it stands, so the proposal itself must be fresh instead.
  if (visitorOperation) require(at - operation.iat <= 600, "operation_lifetime");
  else require(operation.exp > operation.iat && operation.exp - operation.iat <= 120, "operation_lifetime");
  trustBundle(context.currentTrust, context, at);
  if (visitorOperation) {
    require(visitorPolicyShape(operation, context) && operation.previousTrustVersion === context.currentTrust.version, "visitor_policy_bounds");
    return operation;
  }
  if (keyOperation) {
    require(operation.operationVersion === 1 && operation.profile === PROFILE && operation.algorithm === ALG && operation.subject === context.issuer && operation.previousTrustVersion === context.currentTrust.version, "key_operation_binding");
    b64(operation.proposedTrustDigest, 32, "proposed_trust_digest");
    require(hash(JSON.stringify(operation.proposedTrustBundle)) === operation.proposedTrustDigest, "proposed_trust_digest");
    trustBundle(operation.proposedTrustBundle, context, at);
    const expected = structuredClone(context.currentTrust); expected.version++; expected.iat = operation.iat; expected.exp = operation.iat + 365 * 86400;
    if (operation.action === "rotate") {
      require(operation.targetKeyId === null && operation.replacementKeyId === context.issuer + "#issuer-" + expected.version, "replacement_key_id");
      b64(operation.replacementThumbprint, 32, "replacement_thumbprint");
      const added = operation.proposedTrustBundle.keys.at(-1);
      require(added?.id === operation.replacementKeyId && !added.compromised && equal(added.purposes, ["credential", "status"]), "replacement_key_purpose");
      const pub = pqPublic(added.publicKey);
      require(await calculateJwkThumbprint(pub) === operation.replacementThumbprint, "replacement_thumbprint");
      expected.keys.push(added);
    } else if (operation.action === "compromise-key") {
      text(operation.targetKeyId, 2048, "target_key_id"); require(operation.replacementKeyId === null && operation.replacementThumbprint === null, "unexpected_replacement");
      const target = expected.keys.find((key) => key.id === operation.targetKeyId); require(target && !target.compromised, "target_key_not_active"); target.compromised = true;
    } else {
      require(operation.targetKeyId === null && operation.replacementKeyId === null && operation.replacementThumbprint === null && expected.algorithms.includes(ALG), "disable_algorithm_binding"); expected.algorithms = [];
    }
    require(equal(operation.proposedTrustBundle, expected), "unexpected_trust_change");
  } else if (recoveryOperation) {
    require(operation.operationVersion === 1 && operation.profile === PROFILE && operation.algorithm === ALG && operation.subject === context.issuer && operation.previousTrustVersion === context.currentTrust.version, "recovery_operation_binding");
    // Once any commitment or succession exists, only the recovery key itself may change it.
    require(context.recoveryCommitted === false && operation.generation === 1, "recovery_already_committed");
    b64(operation.recoveryThumbprint, 32, "recovery_thumbprint"); b64(operation.anchorThumbprint, 32, "anchor_thumbprint");
    require(Object.keys(operation.recoveryPublicKey ?? {}).sort().join() === "alg,kty,pub", "recovery_public_key");
    const recovery = pqPublic(operation.recoveryPublicKey);
    require(await calculateJwkThumbprint(recovery) === operation.recoveryThumbprint && await calculateJwkThumbprint(pqPublic(context.anchor)) === operation.anchorThumbprint, "recovery_thumbprint");
    // The recovery key must be held apart from every key this deployment already uses.
    const inUse = [context.anchor, context.currentTrust.verifier.publicKey, ...context.currentTrust.keys.map((key) => key.publicKey)];
    for (const key of inUse) require(await calculateJwkThumbprint(pqPublic(key)) !== operation.recoveryThumbprint, "recovery_key_already_in_use");
  } else {
    require(["approve", "reject", "revoke"].includes(operation.action) && typeof operation.enrollmentId === "string" && UUID.test(operation.enrollmentId) && typeof operation.subject === "string" && operation.subject.startsWith("urn:uuid:") && UUID.test(operation.subject.slice(9)), "enrollment_binding");
    b64(operation.holderThumbprint, 32, "holder_thumbprint");
    // A visitor token was never approved by an operator; the one operator act on it is revocation.
    const visitor = operation.credentialType === VISITOR_TYPE;
    require(!visitor || (operation.action === "revoke" && operation.profile === PROFILE), "visitor_revoke_only");
    const human = operation.credentialType === "ApprovedPerson" || visitor, machine = operation.credentialType === "ApprovedMachine";
    require((operation.profile === PROFILE && (human || machine)) || (operation.profile === "wallet-interop-v1" && human), "credential_profile");
    const scope = visitor ? VISITOR_SCOPE : operation.profile === "wallet-interop-v1" ? "compat:demo" : human ? "human:demo" : "records:read";
    require(Array.isArray(operation.scopes) && operation.scopes.length <= 1 && operation.scopes.every((x) => x === scope), "scope_policy");
    fields(operation.claims, human ? "displayName" : "owner,purpose", "claims_schema");
    if (human) text(operation.claims.displayName, 100, "display_name"); else { text(operation.claims.owner, 100, "machine_owner"); text(operation.claims.purpose, 250, "machine_purpose"); }
    text(operation.assurance, 1000, "assurance"); integer(operation.validitySeconds, 60, 30 * 86400, "credential_validity");
  }
  return operation;
}

/** Invalid proposals/digests fail before invoking the supplied signing-key loader. */
export async function signReviewedProposal(frozen, context, confirmDigest, loadSigningKey, at = now()) {
  require(typeof confirmDigest === "string" && /^[0-9a-f]{128}$/.test(confirmDigest) && confirmDigest === frozen.reviewedFileSha512, "reviewed_file_digest_required_or_mismatch");
  await validateProposal(frozen.operation, context, at);
  const operator = await loadSigningKey();
  const expected = await calculateJwkThumbprint(pqPublic(context.anchor));
  require(await calculateJwkThumbprint(pqPublic(operator.publicKey)) === expected, "operator_public_key_mismatch");
  const derived = createPublicKey(createPrivateKey({ key: operator.privateKey, format: "jwk" })).export({ format: "jwk" });
  require(await calculateJwkThumbprint(pqPublic(derived)) === expected, "operator_private_key_mismatch");
  const typ = frozen.operation.action === VISITOR_ACTION ? VISITOR_POLICY_TYP : "operator-approval+jwt";
  const token = await sign(frozen.operation, operator.privateKey, { typ });
  const checked = await verify(token, context.anchor, { typ });
  require(equal(checked, frozen.operation), "signed_payload_mismatch"); return token;
}
