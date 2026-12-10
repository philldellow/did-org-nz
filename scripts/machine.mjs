import { readFileSync, writeFileSync, mkdirSync, renameSync } from "node:fs";
import { dirname } from "node:path";
import { createPrivateKey } from "node:crypto";
import { decodeJwt, decodeProtectedHeader } from "jose";
import {
  keypair,
  hash,
  thumbprint,
  sign,
  verify,
  now,
  random,
  PROFILE,
  ALG,
} from "../src/crypto.mjs";
import { createIssuanceProof } from "../src/protocol.mjs";
import { initialAuthority, advanceAuthority } from "../src/authority.mjs";
const [action, ...args] = process.argv.slice(2),
  flags = Object.fromEntries(
    args
      .filter((_, i) => i % 2 === 0)
      .map((x, i) => [x.replace(/^--/, ""), args[i * 2 + 1]]),
  );
const issuer =
    flags.issuer || process.env.ISSUER_URL || "https://localhost:8780",
  rp = flags.rp || process.env.RP_URL || "https://localhost:8782",
  file = flags.state || ".secrets/machine/client.json";
// The state file holds the pinned owner authority: replace it atomically.
const save = (state) => {
  const temporary = file + "." + random() + ".tmp";
  writeFileSync(temporary, JSON.stringify(state), { mode: 0o600, flag: "wx" });
  renameSync(temporary, file);
};
async function trust(state) {
  if (!state.anchor)
    throw new Error(
      "Owner trust anchor must be imported using keygen --anchor owner-anchor.json",
    );
  const published = async (path) => {
    const r = await fetch(issuer + path, {
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (r.status === 404) return undefined;
    if (!r.ok) throw new Error("Trust material unavailable");
    const text = await r.text();
    if (text.length > 400000) throw new Error("Trust material too large");
    return text;
  };
  const token = await published("/trust.jws");
  if (token === undefined) throw new Error("Trust material unavailable");
  if (token.length > 100000) throw new Error("Trust bundle too large");
  // Follow an owner-anchor succession only through the recovery key pinned in this state file.
  // On first contact the deployment identity is learned from a bundle the imported anchor signed.
  let deploymentId = state.deploymentId;
  if (!deploymentId) {
    const first = await verify(token, state.anchor, { typ: "trust-bundle+jwt" });
    if (typeof first.deploymentId !== "string" || first.deploymentId !== first.iss)
      throw new Error("Invalid trust policy");
    deploymentId = first.deploymentId;
  }
  const history = await published("/anchor-succession.json");
  let successions;
  try {
    successions = history === undefined ? [] : JSON.parse(history);
  } catch {
    throw new Error("Trust material unavailable");
  }
  const advanced = await advanceAuthority(
    state.authority || initialAuthority(state.anchor, deploymentId),
    { commitment: await published("/recovery-commitment.jws"), successions },
  );
  if (advanced.changed || !state.authority) {
    // Versions shown by a retired anchor must not bind its successor; the succession's own
    // minimum trust version is the floor across the change.
    if (advanced.state.adopted.length !== (state.authority?.adopted.length ?? 0))
      delete state.checkpoint;
    state.authority = advanced.state;
    state.anchor = advanced.state.anchor;
    save(state);
  }
  const bundle = await verify(token, state.anchor, { typ: "trust-bundle+jwt" });
  if (state.authority && bundle.version < state.authority.minTrustVersion)
    throw new Error("Trust bundle predates the owner anchor succession");
  if (
    bundle.issuer !== issuer ||
    bundle.deploymentId !== bundle.iss ||
    bundle.profile !== PROFILE ||
    !bundle.algorithms?.includes(ALG) ||
    bundle.verifier?.id !== rp ||
    bundle.exp <= now() ||
    !Number.isSafeInteger(bundle.version) ||
    bundle.version < 1
  )
    throw new Error("Invalid trust policy");
  if (state.deploymentId && state.deploymentId !== bundle.deploymentId)
    throw new Error("Deployment identity changed");
  if (
    state.checkpoint &&
    (bundle.version < state.checkpoint.version ||
      (bundle.version === state.checkpoint.version &&
        hash(token) !== state.checkpoint.digest))
  )
    throw new Error("Trust rollback or conflicting version rejected");
  state.deploymentId = bundle.deploymentId;
  state.checkpoint = { version: bundle.version, digest: hash(token) };
  save(state);
  return bundle;
}
async function api(url, body, headers = {}) {
  const r = await fetch(url, {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json", ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    redirect: "error",
  });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || JSON.stringify(data));
  return { data, cookie: r.headers.get("set-cookie")?.split(";")[0] };
}
try {
  if (action === "keygen") {
    if (!flags.anchor)
      throw new Error(
        "keygen --anchor <owner-controlled public anchor.json> [--issuer https://...] [--rp https://...] [--state restricted-file]",
      );
    const anchor = JSON.parse(readFileSync(flags.anchor));
    if (anchor.kty !== "AKP" || anchor.alg !== ALG || anchor.priv)
      throw new Error("Invalid public PQ owner anchor");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(
      file,
      JSON.stringify({ ...(await keypair()), issuer, rp, anchor }),
      { mode: 0o600, flag: "wx" },
    );
    console.log(
      "Machine holder key created locally at " +
        file +
        "; owner anchor fingerprint " +
        (await thumbprint(anchor)),
    );
  } else if (action === "trust") {
    // Verifies current trust and reports the pinned owner authority; contacts nothing else.
    const state = JSON.parse(readFileSync(file));
    const bundle = await trust(state);
    console.log(
      JSON.stringify({
        trustVersion: bundle.version,
        anchorThumbprint: await thumbprint(state.anchor),
        authorityGeneration: state.authority?.generation ?? 0,
        recoveryKeyPinned: !!state.authority?.recoveryKey,
      }),
    );
  } else if (action === "enroll") {
    if (
      !flags.email ||
      !flags["password-file"] ||
      !flags.purpose ||
      !flags.owner
    )
      throw new Error(
        "enroll --email account --password-file path --purpose text --owner responsible-person [--state path]",
      );
    const state = JSON.parse(readFileSync(file));
    const { data: login, cookie } = await api(issuer + "/api/login", {
      email: flags.email,
      password: readFileSync(flags["password-file"], "utf8").trim(),
    });
    const { data: e } = await api(
      issuer + "/api/enroll",
      {
        kind: "machine",
        profile: PROFILE,
        publicKey: state.publicKey,
        claims: { owner: flags.owner, purpose: flags.purpose },
        scopes: ["records:read"],
      },
      { cookie, "x-csrf-token": login.csrf },
    );
    state.enrollmentId = e.id;
    writeFileSync(file, JSON.stringify(state), { mode: 0o600 });
    console.log(
      "Pending enrollment " + e.id + "; operator must approve this exact key.",
    );
  } else if (action === "collect") {
    const state = JSON.parse(readFileSync(file));
    const bundle = await trust(state);
    const { data: login, cookie } = await api(issuer + "/api/login", {
      email: flags.email,
      password: readFileSync(flags["password-file"], "utf8").trim(),
    });
    const { data: offer } = await api(
      issuer + "/api/offer/" + state.enrollmentId,
      {},
      { cookie, "x-csrf-token": login.csrf },
    );
    const jwt = await createIssuanceProof({
      privateKey: createPrivateKey({ key: state.privateKey, format: "jwk" }),
      publicJwk: state.publicKey,
      issuer,
      nonce: offer.nonce,
      credentialConfigurationId: "approved-machine-pq",
    });
    const { data: result } = await api(
      issuer + "/credential",
      {
        credential_configuration_id: "approved-machine-pq",
        proofs: { jwt: [jwt] },
      },
      { authorization: "Bearer " + offer.accessToken },
    );
    const token = result.credentials[0].credential,
      h = decodeProtectedHeader(token),
      key = bundle.keys.find(
        (k) =>
          k.id === h.kid && !k.compromised && k.purposes.includes("credential"),
      );
    if (!key) throw new Error("Untrusted issuer credential key");
    const credential = await verify(token, key.publicKey, {
      typ: "vc+jwt",
      issuer,
    });
    if (
      credential.credentialSubject?.profile !== PROFILE ||
      !credential.type?.includes("ApprovedMachine") ||
      (await thumbprint(credential.cnf?.jwk)) !==
        (await thumbprint(state.publicKey)) ||
      credential.exp <= now()
    )
      throw new Error("Credential binding or profile mismatch");
    state.credential = token;
    save(state);
    console.log(
      "Verified holder-bound machine credential stored in restricted client file.",
    );
  } else if (action === "call") {
    const state = JSON.parse(readFileSync(file));
    if (!state.credential) throw new Error("Collect approved credential first");
    const bundle = await trust(state);
    const { data: request } = await api(rp + "/api/presentation", {
      kind: "machine",
      scope: flags.scope || "records:read",
    });
    if (request.request_uri !== rp + "/request/" + request.id)
      throw new Error("Unexpected verifier request destination");
    const jwt = (
      await fetch(request.request_uri, {
        redirect: "error",
        signal: AbortSignal.timeout(5000),
      })
    ).text();
    const req = await verify(await jwt, bundle.verifier.publicKey, {
      typ: "oauth-authz-req+jwt",
      audience: "https://self-issued.me/v2",
    });
    if (
      req.client_id !== rp ||
      req.response_uri !== rp + "/response" ||
      req.state !== request.id ||
      !req.nonce ||
      req.exp <= now() ||
      req.exp > now() + 120
    )
      throw new Error("Verifier request binding failed");
    const vc = decodeJwt(state.credential);
    const vp = await sign(
      {
        iss: await thumbprint(state.publicKey),
        aud: rp,
        nonce: req.nonce,
        iat: now(),
        exp: now() + 90,
        vp: {
          "@context": ["https://www.w3.org/ns/credentials/v2"],
          type: ["VerifiablePresentation"],
          holder: vc.sub,
          verifiableCredential: [state.credential],
        },
      },
      state.privateKey,
      { typ: "vp+jwt" },
    );
    const { data: result } = await api(rp + "/response", {
      state: req.state,
      vp_token: { identity: [vp] },
    });
    const access = result.access_token || result.grant;
    const path = flags.path || "/api/records";
    if (!["/api/records", "/api/admin"].includes(path))
      throw new Error("Unconfigured API path");
    const url = rp + path;
    const proof = await sign(
      { htm: "GET", htu: url, iat: now(), jti: random(), ath: hash(access) },
      state.privateKey,
      { typ: "dpop+jwt", jwk: true },
    );
    const { data } = await api(url, undefined, {
      authorization: "DPoP " + access,
      dpop: proof,
    });
    console.log(JSON.stringify(data, null, 2));
  } else
    throw new Error("Commands: keygen, trust, enroll, collect, call. See README.md.");
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}
