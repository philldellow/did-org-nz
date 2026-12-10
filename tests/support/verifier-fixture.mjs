// Shared relying-party fixture: synthetic signed issuer over loopback, real startVerifier.
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { decodeJwt } from "jose";
import { keypair, sign, thumbprint, now, random, hash, ALG, PROFILE } from "../../src/crypto.mjs";
import { startVerifier } from "../../src/verifier.mjs";

// Isolated signed fixture issuer, not an independent wallet or real TLS/device acceptance claim.
export async function fixture(t, { configure } = {}) {
  const root = mkdtempSync(join(tmpdir(), "did-verifier-test-"));
  const data = join(root, "public"),
    secrets = join(root, "rp-private");
  mkdirSync(data);
  mkdirSync(join(secrets, "verifier"), { recursive: true });
  const [operator, issuer, holder, verifier] = await Promise.all([
    keypair(),
    keypair(),
    keypair(),
    keypair(),
  ]);
  const c = {
    data,
    secrets,
    issuer: "https://issuer.example.test",
    rp: "https://rp.example.test",
    wallet: "https://wallet.example.test",
    host: "127.0.0.1",
    rpPort: 0,
    demo: true,
  };
  const deployment = { id: random(), issuer: c.issuer, rp: c.rp };
  writeFileSync(join(data, "deployment.json"), JSON.stringify(deployment));
  writeFileSync(join(data, "anchor.json"), JSON.stringify(operator.publicKey));
  writeFileSync(
    join(secrets, "verifier", "key.json"),
    JSON.stringify(verifier),
  );
  const bundle = {
    iss: deployment.id,
    deploymentId: deployment.id,
    issuer: c.issuer,
    version: 1,
    iat: now(),
    exp: now() + 3600,
    profile: PROFILE,
    algorithms: [ALG],
    keys: [
      {
        id: c.issuer + "#issuer-1",
        publicKey: issuer.publicKey,
        purposes: ["credential", "status"],
        compromised: false,
      },
    ],
    verifier: { id: c.rp, publicKey: verifier.publicKey },
    policy: {
      credentialTypes: ["ApprovedPerson", "ApprovedMachine"],
      maxStatusAge: 60,
      grantLifetime: 300,
      transactionLifetime: 120,
    },
  };
  const state = {
    trust: await sign(bundle, operator.privateKey, { typ: "trust-bundle+jwt" }),
    revoked: false,
    statusUnavailable: false,
    statusAge: 0,
    statusUrl: null,
  };
  state.initialTrust = state.trust;
  writeFileSync(join(data, "trust.jws"), state.trust);
  const signing = (p) =>
    sign(p, issuer.privateKey, { typ: "vc+jwt", kid: c.issuer + "#issuer-1" });
  const remote = http.createServer(async (req, res) => {
    if (req.url === "/trust.jws") {
      res.end(state.trust);
      return;
    }
    if (req.url === "/visitor-policy.jws") {
      if (!state.visitorPolicy) res.writeHead(404);
      res.end(state.visitorPolicy || "");
      return;
    }
    if (req.url !== "/status/1" || state.statusUnavailable) {
      res.writeHead(503);
      res.end();
      return;
    }
    const bits = Buffer.alloc(16384);
    if (state.revoked) bits[0] = 128;
    const time = now() - state.statusAge;
    const value = await signing({
      iss: c.issuer,
      iat: time,
      exp: time + 60,
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      id: c.issuer + "/status/1",
      validFrom: new Date(time * 1000).toISOString(),
      validUntil: new Date((time + 60) * 1000).toISOString(),
      type: ["VerifiableCredential", "BitstringStatusListCredential"],
      issuer: c.issuer,
      credentialSubject: {
        id: c.issuer + "/status/1#list",
        type: "BitstringStatusList",
        statusPurpose: "revocation",
        encodedList: "u" + gzipSync(bits).toString("base64url"),
      },
    });
    res.end(value);
  });
  remote.listen(0, "127.0.0.1");
  await once(remote, "listening");
  c.issuerInternal = "http://127.0.0.1:" + remote.address().port;
  if (configure) await configure(c);
  let rp = startVerifier(c);
  await once(rp.server, "listening");
  let origin = "http://127.0.0.1:" + rp.server.address().port;
  /** Stops the relying party and starts it again on the same data and keys (new loopback port). */
  const restart = async () => {
    await rp.oidcReady;
    await new Promise((r) => rp.server.close(r));
    rp.server.closeAllConnections?.();
    rp.db.close();
    rp = startVerifier(c);
    await once(rp.server, "listening");
    origin = "http://127.0.0.1:" + rp.server.address().port;
    await rp.oidcReady;
  };
  t.after(async () => {
    await Promise.all([
      new Promise((r) => rp.server.close(r)),
      new Promise((r) => remote.close(r)),
    ]);
    rp.db.close();
    rmSync(root, { recursive: true, force: true });
  });
  const makeVc = async (kind = "human", change = {}, subjectChange = {}) => {
    const id = "urn:uuid:" + random(),
      subject = "urn:uuid:" + random(),
      time = now();
    return signing({
      iss: c.issuer,
      sub: subject,
      jti: id,
      id,
      iat: time,
      nbf: time,
      exp: time + 600,
      validFrom: new Date(time * 1000).toISOString(),
      validUntil: new Date((time + 600) * 1000).toISOString(),
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      type: [
        "VerifiableCredential",
        kind === "human" ? "ApprovedPerson" : kind === "visitor" ? "DemoVisitor" : "ApprovedMachine",
      ],
      issuer: c.issuer,
      credentialSubject: {
        id: subject,
        profile: PROFILE,
        scopes: [kind === "human" ? "human:demo" : kind === "visitor" ? "visitor:demo" : "records:read"],
        assurance: kind === "visitor" ? "Self-registered demonstration visitor" : "Synthetic operator approval",
        approvalRecord: random(),
        ...(kind === "machine"
          ? { owner: "Synthetic operator", purpose: "Read synthetic record" }
          : {}),
        ...subjectChange,
      },
      cnf: { jwk: holder.publicKey },
      credentialStatus: {
        id: c.issuer + "/status/1#0",
        type: "BitstringStatusListEntry",
        statusPurpose: "revocation",
        statusListIndex: "0",
        statusListCredential: c.issuer + "/status/1",
      },
      ...change,
    });
  };
  const request = async (path, options = {}) => fetch(origin + path, options);
  const transaction = async (kind = "human") => {
    const r = await request(
      "/api/presentation",
      kind === "human"
        ? {}
        : {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ kind }),
          },
    );
    const result = await r.json();
    assert.equal(r.status, 201, JSON.stringify(result));
    const jar = await request("/request/" + result.id);
    assert.equal(jar.status, 200);
    return {
      ...result,
      nonce: decodeJwt(await jar.text()).nonce,
      cookie: r.headers.get("set-cookie")?.split(";")[0],
    };
  };
  const presentation = async (tx, vc, change = {}, key = holder) => {
    const payload = decodeJwt(vc),
      time = now();
    const vp = await sign(
      {
        iss: await thumbprint(holder.publicKey),
        aud: c.rp,
        nonce: tx.nonce,
        iat: time,
        exp: time + 120,
        vp: {
          "@context": ["https://www.w3.org/ns/credentials/v2"],
          type: ["VerifiablePresentation"],
          holder: payload.sub,
          verifiableCredential: [vc],
        },
        ...change,
      },
      key.privateKey,
      { typ: "vp+jwt" },
    );
    return { state: tx.id, vp_token: { identity: [vp] } };
  };
  const submit = (body) =>
    request("/response", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  return {
    get origin() {
      return origin;
    },
    c,
    get rp() {
      return rp;
    },
    restart,
    request,
    transaction,
    makeVc,
    presentation,
    submit,
    state,
    bundle,
    deployment,
    operator,
    issuer,
    holder,
    verifier,
    signing,
  };
}

