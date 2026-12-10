// Owner-anchor continuity: a pre-committed offline recovery key can authorise replacement of a
// lost or compromised owner anchor. Pure validation and state transitions only; no file or
// network access here, and no dependency of its own: the server binds it to Node (src/authority.mjs)
// and the browser wallet binds the same file to WebCrypto, so there is one implementation.
//
// Two standard JWS objects, both ML-DSA-87 through the same maintained JOSE library:
//   recovery-commitment+jwt  signed by the CURRENT owner anchor, names the recovery public key.
//   anchor-succession+jwt    signed by the pinned RECOVERY key, names the new anchor and the next
//                            recovery key.
// The trust bundle schema is deliberately untouched: deployed wallets that reject unknown trust
// fields keep working and simply do not follow a succession.
//
// A client that has pinned a commitment never lets the anchor alone replace it. A client that
// never pinned one cannot follow a succession and stays on its old anchor, failing closed once
// trust is signed by the new one.
export const COMMITMENT_TYP = "recovery-commitment+jwt";
export const SUCCESSION_TYP = "anchor-succession+jwt";
export const COMMITMENT_FILE = "recovery-commitment.jws";
export const SUCCESSION_FILE = "anchor-succession.json";
export const MAX_GENERATIONS = 16;
export const SUCCESSION_REASONS = ["compromise", "loss", "rotation"];
/** Upper bound for a succession's trust floor, far below the operator schema's version limit. */
export const MAX_TRUST_FLOOR = 2 ** 31;
/** Durable objects carry no expiry; allow a client clock slightly behind the signer's. */
const CLOCK_SKEW = 60;

const COMMITMENT_FIELDS =
  "iss,v,deploymentId,generation,anchorThumbprint,recoveryKey,recoveryThumbprint,iat";
const SUCCESSION_FIELDS =
  "iss,v,deploymentId,generation,previousAnchorThumbprint,newAnchor,newAnchorThumbprint,nextRecoveryKey,nextRecoveryThumbprint,minTrustVersion,reason,iat";

const reject = (message) => {
  throw new Error("Authority rejected: " + message);
};
const exact = (value, names, what) => {
  const expected = names.split(",").sort();
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).sort().join() !== expected.join()
  )
    reject(what + " has unexpected fields");
};
const integer = (v, min) => Number.isSafeInteger(v) && v >= min;
/**
 * deps: decodeJwt(token), publicOnly(jwk), thumbprint(jwk) -> Promise<string>,
 * verify(token, jwk, { typ, issuer }) -> Promise<payload>, hash(string) -> string | Promise<string>,
 * now() -> seconds.
 */
export function makeAuthority({ decodeJwt, publicOnly, thumbprint, verify, hash, now }) {
/** Public ML-DSA-87 key with the exact encoded length; never passes private members through. */
const pqKey = (key) => {
  if (key === null || typeof key !== "object" || Array.isArray(key))
    reject("public key is not an object");
  if (Object.keys(key).some((n) => !["kty", "alg", "pub"].includes(n)))
    reject("public key carries unexpected members");
  const value = publicOnly(key);
  // 2592 bytes is exactly 3456 unpadded base64url characters, with no spare bits to vary.
  if (!/^[A-Za-z0-9_-]{3456}$/.test(value.pub)) reject("public key encoding");
  return value;
};

const initialAuthority = (anchor, deploymentId) => {
  if (typeof deploymentId !== "string" || !deploymentId)
    reject("deployment identity required");
  return {
    v: 1,
    deploymentId,
    anchor: pqKey(anchor),
    generation: 0,
    recoveryKey: null,
    minTrustVersion: 0,
    adopted: [],
    retired: [],
  };
};

const checkState = (state) => {
  if (
    state?.v !== 1 ||
    typeof state.deploymentId !== "string" ||
    !integer(state.generation, 0) ||
    state.generation > MAX_GENERATIONS ||
    !integer(state.minTrustVersion, 0) ||
    !Array.isArray(state.adopted) ||
    !Array.isArray(state.retired) ||
    (state.generation === 0) !== (state.recoveryKey === null)
  )
    reject("pinned authority state is invalid");
  pqKey(state.anchor);
  if (state.recoveryKey) pqKey(state.recoveryKey);
};

async function commitmentPayload({
  deploymentId,
  anchor,
  recoveryKey,
  generation,
  at = now(),
}) {
  const payload = {
    iss: deploymentId,
    v: 1,
    deploymentId,
    generation,
    anchorThumbprint: await thumbprint(pqKey(anchor)),
    recoveryKey: pqKey(recoveryKey),
    recoveryThumbprint: await thumbprint(pqKey(recoveryKey)),
    iat: at,
  };
  if (payload.anchorThumbprint === payload.recoveryThumbprint)
    reject("recovery key must differ from the owner anchor");
  if (!integer(generation, 1) || generation > MAX_GENERATIONS)
    reject("commitment generation");
  return payload;
}

/** Verifies a commitment under the given anchor and returns its payload. */
async function checkCommitment(token, anchor, deploymentId, at = now()) {
  const p = await verify(token, pqKey(anchor), {
    typ: COMMITMENT_TYP,
    issuer: deploymentId,
  });
  exact(p, COMMITMENT_FIELDS, "recovery commitment");
  const key = pqKey(p.recoveryKey);
  if (
    p.v !== 1 ||
    p.deploymentId !== deploymentId ||
    !integer(p.generation, 1) ||
    p.generation > MAX_GENERATIONS ||
    !integer(p.iat, 1) ||
    p.iat > at + CLOCK_SKEW ||
    p.anchorThumbprint !== (await thumbprint(anchor)) ||
    p.recoveryThumbprint !== (await thumbprint(key)) ||
    p.recoveryThumbprint === p.anchorThumbprint
  )
    reject("recovery commitment binding");
  return p;
}

/** Pure field/binding validation of a succession payload against the pinned state. */
async function checkSuccessionPayload(p, state, at = now()) {
  checkState(state);
  if (!state.recoveryKey) reject("no recovery key is pinned");
  exact(p, SUCCESSION_FIELDS, "anchor succession");
  const newAnchor = pqKey(p.newAnchor),
    next = pqKey(p.nextRecoveryKey);
  const oldAnchorTp = await thumbprint(state.anchor),
    oldRecoveryTp = await thumbprint(state.recoveryKey),
    newAnchorTp = await thumbprint(newAnchor),
    nextTp = await thumbprint(next);
  if (
    p.v !== 1 ||
    p.iss !== state.deploymentId ||
    p.deploymentId !== state.deploymentId ||
    p.generation !== state.generation ||
    p.generation >= MAX_GENERATIONS ||
    p.previousAnchorThumbprint !== oldAnchorTp ||
    p.newAnchorThumbprint !== newAnchorTp ||
    p.nextRecoveryThumbprint !== nextTp ||
    !integer(p.minTrustVersion, 1) ||
    p.minTrustVersion > MAX_TRUST_FLOOR ||
    p.minTrustVersion < state.minTrustVersion ||
    !SUCCESSION_REASONS.includes(p.reason) ||
    !integer(p.iat, 1) ||
    p.iat > at + CLOCK_SKEW
  )
    reject("anchor succession binding");
  // Every key gets exactly one role, and no key this state has seen retired may return.
  if (
    new Set([oldAnchorTp, oldRecoveryTp, newAnchorTp, nextTp]).size !== 4 ||
    state.retired.includes(newAnchorTp) ||
    state.retired.includes(nextTp)
  )
    reject("succession must introduce a new anchor and a new recovery key");
  return { newAnchor, nextRecoveryKey: next };
}

async function checkSuccession(token, state, at = now()) {
  checkState(state);
  if (!state.recoveryKey) reject("no recovery key is pinned");
  const p = await verify(token, state.recoveryKey, {
    typ: SUCCESSION_TYP,
    issuer: state.deploymentId,
  });
  return { payload: p, ...(await checkSuccessionPayload(p, state, at)) };
}

const peek = (token, what) => {
  try {
    if (typeof token !== "string" || token.length > 100000) throw 0;
    return decodeJwt(token);
  } catch {
    reject(what + " is not a signed object");
  }
};

/**
 * Advances pinned authority using published material. Unverified fields are only ever used to
 * decide WHICH pinned key must verify an object, never to trust it.
 * Returns { state, changed, stranded }: stranded means a succession exists that this state
 * cannot authenticate, so the caller keeps its old anchor and must fail closed on newer trust.
 */
async function advanceAuthority(
  input,
  { commitment, successions = [] } = {},
  at = now(),
) {
  checkState(input);
  if (!Array.isArray(successions) || successions.length > MAX_GENERATIONS)
    reject("succession history is malformed or too long");
  let state = structuredClone(input);
  const before = JSON.stringify(state);

  const considerCommitment = async () => {
    if (commitment === undefined || commitment === null) return;
    const claimed = peek(commitment, "recovery commitment");
    // A commitment for some other anchor says nothing about ours.
    if (claimed.anchorThumbprint !== (await thumbprint(state.anchor))) return;
    const p = await checkCommitment(
      commitment,
      state.anchor,
      state.deploymentId,
      at,
    );
    if (state.recoveryKey) {
      if (
        p.generation !== state.generation ||
        p.recoveryThumbprint !== (await thumbprint(state.recoveryKey))
      )
        reject(
          "published recovery commitment conflicts with the pinned one; the owner anchor alone cannot change it",
        );
      return;
    }
    state.generation = p.generation;
    state.recoveryKey = pqKey(p.recoveryKey);
  };

  await considerCommitment();
  let stranded = false;
  for (const token of successions) {
    const claimed = peek(token, "anchor succession");
    if (!integer(claimed.generation, 1)) reject("anchor succession generation");
    if (claimed.generation < state.generation) continue; // history before our pin
    if (claimed.generation > state.generation || !state.recoveryKey) {
      stranded = true;
      break;
    }
    const checked = await checkSuccession(token, state, at);
    const leaving = [
      await thumbprint(state.anchor),
      await thumbprint(state.recoveryKey),
    ];
    state = {
      ...state,
      anchor: checked.newAnchor,
      recoveryKey: checked.nextRecoveryKey,
      generation: state.generation + 1,
      minTrustVersion: checked.payload.minTrustVersion,
      adopted: [...state.adopted, await hash(token)],
      retired: [...state.retired, ...leaving],
    };
  }
  await considerCommitment();
  checkState(state);
  return { state, changed: JSON.stringify(state) !== before, stranded };
}
  return { pqKey, initialAuthority, commitmentPayload, checkCommitment, checkSuccessionPayload, checkSuccession, advanceAuthority };
}
