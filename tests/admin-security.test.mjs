import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { mkdtempSync, rmSync, renameSync, existsSync } from "node:fs";
import { join, resolve, dirname, basename } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as pause } from "node:timers/promises";
import { createPrivateKey } from "node:crypto";
import { generateKeyPair, SignJWT, exportJWK } from "jose";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { keypair, sign, random, now, PROFILE } from "../src/crypto.mjs";
import { createIssuanceProof } from "../src/protocol.mjs";

async function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), "did-admin-security-"));
  const c = {
    data: join(root, "data"),
    secrets: join(root, "secrets"),
    issuer: "https://issuer.security.test",
    rp: "https://rp.security.test",
    wallet: "https://wallet.security.test",
    issuerPort: 0,
    host: "127.0.0.1",
    cookieSecure: true,
    demo: true,
  };
  const keys = await setup(c);
  const issuer = startIssuer(c);
  await once(issuer.server, "listening");
  const base = "http://127.0.0.1:" + issuer.server.address().port;
  t.after(async () => {
    issuer.server.closeAllConnections();
    await new Promise((resolveClosed) => issuer.server.close(resolveClosed));
    issuer.db.close();
    const target = resolve(root);
    assert.equal(resolve(dirname(target)), resolve(tmpdir()));
    assert(basename(target).startsWith("did-admin-security-"));
    rmSync(target, { recursive: true, force: true });
  });
  const call = async (path, body, headers = {}) => {
    const response = await fetch(base + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return {
      status: response.status,
      data: await response.json(),
      cookie: response.headers.get("set-cookie")?.split(";")[0],
    };
  };
  const registered = await call("/api/register", {
    email: "synthetic-security@example.test",
    password: random(),
    displayName: "Synthetic Security Holder",
  });
  assert.equal(registered.status, 200);
  const auth = {
    cookie: registered.cookie,
    "x-csrf-token": registered.data.csrf,
  };
  const enroll = async (holder) => {
    const result = await call(
      "/api/enroll",
      {
        kind: "human",
        profile: PROFILE,
        publicKey: holder.publicKey,
        claims: { displayName: "Synthetic Security Holder" },
        scopes: ["human:demo"],
      },
      auth,
    );
    assert.equal(result.status, 201, JSON.stringify(result.data));
    return result.data;
  };
  const approve = async (enrollment) => {
    const op = await issuer.prepare({
      id: enrollment.id,
      action: "approve",
      assurance: "Synthetic bounded endpoint security test",
    });
    const approval = await sign(op, keys.operator.privateKey, {
      typ: "operator-approval+jwt",
    });
    const result = await call("/api/admin/apply", { approval });
    assert.equal(result.status, 200, JSON.stringify(result.data));
    return { op, approval };
  };
  return { root, c, keys, issuer, base, call, auth, enroll, approve };
}

test("classical compatibility approval and offer cannot be exchanged at strict issuance endpoints", async (t) => {
  const f = await fixture(t),
    key = await generateKeyPair("ES256", { extractable: true }),
    publicKey = { ...(await exportJWK(key.publicKey)), alg: "ES256" };
  const enrolled = await f.call(
    "/api/enroll",
    {
      kind: "human",
      profile: "wallet-interop-v1",
      publicKey,
      claims: { displayName: "Synthetic independent holder" },
      scopes: ["compat:demo"],
    },
    f.auth,
  );
  assert.equal(enrolled.status, 201);
  await f.approve(enrolled.data);
  const offer = await f.call("/api/offer/" + enrolled.data.id, {}, f.auth);
  assert.equal(offer.status, 200);
  const code =
    offer.data.offer.grants[
      "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    ]["pre-authorized_code"];
  const exchanged = await f.call("/token", {
    grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "pre-authorized_code": code,
  });
  assert.equal(exchanged.status, 403);
  assert.match(exchanged.data.error, /strict credential profile/);
});

test("sensitive approval endpoint rejects unsigned, classical, unrelated-key, expired, altered and replayed authority", async (t) => {
  const f = await fixture(t),
    holder = await keypair(),
    enrollment = await f.enroll(holder);
  assert.equal(
    (await f.call("/api/admin/queue", undefined, f.auth)).status,
    403,
  );
  assert.equal(
    (
      await f.call(
        "/api/admin/prepare",
        { id: enrollment.id, action: "approve" },
        f.auth,
      )
    ).status,
    403,
  );
  const op = await f.issuer.prepare({ id: enrollment.id, action: "approve" });
  const unsigned = await f.call("/api/admin/apply", {
    approval: JSON.stringify(op),
  });
  assert(unsigned.status >= 400 && unsigned.status < 500);
  const classical = await generateKeyPair("ES256");
  const classicalApproval = await new SignJWT(op)
    .setProtectedHeader({ alg: "ES256", typ: "operator-approval+jwt" })
    .sign(classical.privateKey);
  assert(
    (await f.call("/api/admin/apply", { approval: classicalApproval }))
      .status >= 400,
  );
  const unrelated = await keypair();
  assert(
    (
      await f.call("/api/admin/apply", {
        approval: await sign(op, unrelated.privateKey, {
          typ: "operator-approval+jwt",
        }),
      })
    ).status >= 400,
  );
  const expired = await sign(
    { ...op, iat: now() - 300, exp: now() - 1 },
    f.keys.operator.privateKey,
    { typ: "operator-approval+jwt" },
  );
  const expiredResult = await f.call("/api/admin/apply", { approval: expired });
  assert(expiredResult.status >= 400);
  assert.match(expiredResult.data.error, /exp|expired/i);
  const substituted = await sign(
    { ...op, holderThumbprint: "substituted-holder-key" },
    f.keys.operator.privateKey,
    { typ: "operator-approval+jwt" },
  );
  assert.equal(
    (await f.call("/api/admin/apply", { approval: substituted })).status,
    403,
  );
  const wrongDeployment = await sign(
    { ...op, deploymentId: "different-deployment" },
    f.keys.operator.privateKey,
    { typ: "operator-approval+jwt" },
  );
  assert.equal(
    (await f.call("/api/admin/apply", { approval: wrongDeployment })).status,
    403,
  );
  assert.equal(f.issuer.db.get("enrollment", enrollment.id).status, "pending");
  const approval = await sign(op, f.keys.operator.privateKey, {
    typ: "operator-approval+jwt",
  });
  assert.equal((await f.call("/api/admin/apply", { approval })).status, 200);
  assert.equal((await f.call("/api/admin/apply", { approval })).status, 403);
  assert.equal(
    f.issuer.db.get("enrollment", enrollment.id).holderThumbprint,
    enrollment.holderThumbprint,
  );
});

test("approved enrollment rejects a substituted holder proof and still issues only to its approved key", async (t) => {
  const f = await fixture(t),
    holder = await keypair(),
    attacker = await keypair();
  const enrollment = await f.enroll(holder);
  await f.approve(enrollment);
  const offer = await f.call("/api/offer/" + enrollment.id, {}, f.auth);
  assert.equal(offer.status, 200);
  const proof = async (key) =>
    createIssuanceProof({
      privateKey: createPrivateKey({ key: key.privateKey, format: "jwk" }),
      publicJwk: key.publicKey,
      issuer: f.c.issuer,
      nonce: offer.data.nonce,
      credentialConfigurationId: "approved-human-pq",
    });
  const issue = (jwt) =>
    f.call(
      "/credential",
      {
        credential_configuration_id: "approved-human-pq",
        proofs: { jwt: [jwt] },
      },
      { authorization: "Bearer " + offer.data.accessToken },
    );
  const rejected = await issue(await proof(attacker));
  assert(rejected.status >= 400, JSON.stringify(rejected.data));
  assert.equal(f.issuer.db.list("credential").length, 0);
  const accepted = await issue(await proof(holder));
  assert.equal(accepted.status, 200, JSON.stringify(accepted.data));
  assert.equal(f.issuer.db.list("credential").length, 1);
  assert.equal(
    f.issuer.db.list("credential")[0].holderThumbprint,
    enrollment.holderThumbprint,
  );
});

test("revocation committed while issuance body is in flight prevents fresh authority from being issued", async (t) => {
  const f = await fixture(t),
    holder = await keypair(),
    enrollment = await f.enroll(holder);
  await f.approve(enrollment);
  const offer = await f.call("/api/offer/" + enrollment.id, {}, f.auth);
  assert.equal(offer.status, 200);
  const proof = await createIssuanceProof({
    privateKey: createPrivateKey({ key: holder.privateKey, format: "jwk" }),
    publicJwk: holder.publicKey,
    issuer: f.c.issuer,
    nonce: offer.data.nonce,
    credentialConfigurationId: "approved-human-pq",
  });
  const body = JSON.stringify({
    credential_configuration_id: "approved-human-pq",
    proofs: { jwt: [proof] },
  });
  let serverRequest;
  const observeRequest = (req) => {
    if (req.url === "/credential") serverRequest = req;
  };
  f.issuer.server.on("request", observeRequest);
  t.after(() => f.issuer.server.off("request", observeRequest));
  let request;
  const resultPromise = new Promise((resolveResponse, rejectResponse) => {
    request = http.request(
      f.base + "/credential",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          authorization: "Bearer " + offer.data.accessToken,
        },
      },
      (response) => {
        let result = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => {
          result += chunk;
        });
        response.on("end", () =>
          resolveResponse({
            status: response.statusCode,
            data: JSON.parse(result),
          }),
        );
        response.on("error", rejectResponse);
      },
    );
    request.on("error", rejectResponse);
    request.write(body.slice(0, 1));
  });
  // Observe the real request stream entering its body iterator. No crypto/protocol mock or source hook is used.
  const deadline = Date.now() + 5000;
  while (
    (!serverRequest || serverRequest.listenerCount("readable") === 0) &&
    Date.now() < deadline
  )
    await pause(5);
  assert(
    serverRequest?.listenerCount("readable") > 0,
    "Issuance endpoint must be awaiting its incomplete request body",
  );
  const revokeOp = await f.issuer.prepare({
    id: enrollment.id,
    action: "revoke",
  });
  const approval = await sign(revokeOp, f.keys.operator.privateKey, {
    typ: "operator-approval+jwt",
  });
  const revoked = await f.call("/api/admin/apply", { approval });
  assert.equal(revoked.status, 200, JSON.stringify(revoked.data));
  assert.equal(f.issuer.db.get("enrollment", enrollment.id).status, "revoked");
  request.end(body.slice(1));
  const result = await resultPromise;
  assert.equal(result.status, 403, JSON.stringify(result.data));
  assert.match(result.data.error, /withdrawn|changed|approved|revoked/i);
  assert.equal(
    f.issuer.db
      .list("credential")
      .filter((v) => v.enrollmentId === enrollment.id).length,
    0,
  );
});

test("established deployment refuses to regenerate missing strict or compatibility signing keys", async (t) => {
  const f = await fixture(t);
  for (const role of [
    "operator",
    "issuer",
    "verifier",
    "compatibility",
    "compatibility-verifier",
  ]) {
    const original = join(f.c.secrets, role, "key.json"),
      missing = original + ".test-missing";
    renameSync(original, missing);
    try {
      await assert.rejects(
        setup(f.c),
        new RegExp("Missing established " + role + " key"),
      );
      assert.equal(
        existsSync(original),
        false,
        "Missing established key must not be silently replaced",
      );
    } finally {
      renameSync(missing, original);
    }
  }
});
