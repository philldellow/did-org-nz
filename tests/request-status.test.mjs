import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createPrivateKey } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { startVerifier } from "../src/verifier.mjs";
import { keypair, sign, verify, thumbprint, random, now, PROFILE } from "../src/crypto.mjs";
import { createIssuanceProof } from "../src/protocol.mjs";

test("request status distinguishes unknown, expired and used without exposing identities or weakening one-use presentation", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "did-request-status-"));
  const c = {
    data: join(directory, "data"), verifierData: join(directory, "verifier"),
    secrets: join(directory, "keys"), issuer: "https://issuer.test",
    wallet: "https://wallet.test", rp: "https://verify.test",
    host: "127.0.0.1", issuerPort: 0, rpPort: 0, cookieSecure: true, demo: true,
  };
  const material = await setup(c);
  const issuer = startIssuer(c);
  await once(issuer.server, "listening");
  const issuing = "http://127.0.0.1:" + issuer.server.address().port;
  c.issuerInternal = issuing;
  const verifier = startVerifier(c);
  await once(verifier.server, "listening");
  const relying = "http://127.0.0.1:" + verifier.server.address().port;
  t.after(async () => {
    await Promise.all([issuer, verifier].map(s => new Promise(done => s.server.close(done))));
    issuer.db.close(); verifier.db.close();
    assert(resolve(directory).startsWith(resolve(tmpdir()) + sep));
    rmSync(directory, { recursive: true, force: true });
  });
  // Real application handlers with an explicit loopback fixture transport.
  // The advertised origins stay HTTPS; this is not a TLS or physical-phone test.
  const call = async (base, path, body, headers = {}) => {
    const response = await fetch(base + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const text = await response.text();
    return {
      status: response.status, text,
      data: response.headers.get("content-type")?.includes("application/json") ? JSON.parse(text) : text,
      type: response.headers.get("content-type"),
      cookie: response.headers.get("set-cookie")?.split(";")[0],
      cache: response.headers.get("cache-control"),
    };
  };
  const email = "synthetic-request-status@example.test";
  const account = await call(issuing, "/api/register", {
    email, password: random(), displayName: "Synthetic request-status holder",
  });
  assert.equal(account.status, 200);
  const auth = { cookie: account.cookie, "x-csrf-token": account.data.csrf };
  const holder = await keypair();
  const enrollment = await call(issuing, "/api/enroll", {
    kind: "human", profile: PROFILE, publicKey: holder.publicKey,
  }, auth);
  assert.equal(enrollment.status, 201);
  assert.equal((await call(issuing, "/api/offer/" + enrollment.data.id, {}, auth)).status, 403);
  const operation = await issuer.prepare({ id: enrollment.data.id, action: "approve", validitySeconds: 3600 });
  await issuer.apply(await sign(operation, material.operator.privateKey, { typ: "operator-approval+jwt" }));
  const offer = await call(issuing, "/api/offer/" + enrollment.data.id, {}, auth);
  const proof = await createIssuanceProof({
    privateKey: createPrivateKey({ key: holder.privateKey, format: "jwk" }),
    publicJwk: holder.publicKey, issuer: c.issuer, nonce: offer.data.nonce,
  });
  const issued = await call(issuing, "/credential", {
    credential_configuration_id: "approved-human-pq", proofs: { jwt: [proof] },
  }, { authorization: "Bearer " + offer.data.accessToken });
  assert.equal(issued.status, 200);
  const credential = issued.data.credentials[0].credential;
  const vc = await verify(credential, material.issuer.publicKey, { typ: "vc+jwt", issuer: c.issuer });
  const newTransaction = () => call(relying, "/api/presentation", {});
  const requestPath = transaction => new URL(transaction.data.request_uri).pathname;
  const assertSafeError = (response, status, code, secrets = []) => {
    assert.equal(response.status, status);
    assert.deepEqual(Object.keys(response.data).sort(), ["error", "errorCode"]);
    assert.equal(response.data.errorCode, code);
    assert.equal(typeof response.data.error, "string");
    assert(response.data.error.length < 300);
    assert.equal(response.cache, "no-store");
    for (const value of [email, credential, proof, holder.publicKey.pub, vc.sub, ...secrets])
      assert.equal(response.text.includes(value), false, "request status must not expose identity, proof or request material");
    assert.equal(response.text.includes("verifiableCredential"), false);
    assert.equal(response.type.includes("application/oauth-authz-req+jwt"), false);
  };
  const unknown = random();
  assertSafeError(await call(relying, "/request/" + unknown), 404, "request_unknown", [unknown]);
  assertSafeError(await call(relying, "/qr/" + unknown), 404, "request_unknown", [unknown]);
  assert.equal((await call(relying, "/response", { state: unknown, vp_token: {} })).status, 409);

  const fresh = await newTransaction();
  assert.equal(fresh.status, 201);
  const freshRequest = await call(relying, requestPath(fresh));
  assert.equal(freshRequest.status, 200);
  assert.match(freshRequest.type, /^application\/oauth-authz-req\+jwt/);
  assert.equal(freshRequest.cache, "no-store");
  const freshQr = await call(relying, "/qr/" + fresh.data.id);
  assert.equal(freshQr.status, 200);
  assert.match(freshQr.type, /^image\/svg\+xml/);
  const jar = await verify(freshRequest.data, material.verifier.publicKey, { typ: "oauth-authz-req+jwt" });
  assert.equal(jar.client_id, c.rp);
  assert.equal(jar.response_uri, c.rp + "/response");
  assert.equal(jar.state, fresh.data.id);
  assert(jar.exp - jar.iat <= 120);
  assert(fresh.data.expiresAt - now() <= 120);
  assert.equal((await call(relying, requestPath(fresh))).data, freshRequest.data, "reading a fresh request must not consume or alter its JWS");
  const holderId = await thumbprint(holder.publicKey);
  const makeVp = (overrides = {}, signer = holder.privateKey) => sign({
    iss: holderId, aud: c.rp, iat: now(), exp: now() + 90, nonce: jar.nonce,
    vp: { "@context": ["https://www.w3.org/ns/credentials/v2"], type: ["VerifiablePresentation"], holder: vc.sub, verifiableCredential: [credential] },
    ...overrides,
  }, signer, { typ: "vp+jwt", jwk: true });
  const wrongHolder = await keypair();
  for (const token of [
    "not-a-jwt",
    await makeVp({ nonce: random() }),
    await makeVp({ aud: "https://wrong-verifier.test" }),
    await makeVp({}, wrongHolder.privateKey),
  ]) {
    const invalid = await call(relying, "/response", { state: jar.state, vp_token: { identity: [token] } });
    assert([400, 403].includes(invalid.status));
    assert.equal(verifier.db.get("transaction", jar.state).used, false);
    assert.equal((await call(relying, requestPath(fresh))).data, freshRequest.data);
  }
  assert.equal((await call(relying, "/protected", undefined, { cookie: fresh.cookie })).status, 403);
  const validBody = { state: jar.state, vp_token: { identity: [await makeVp()] } };
  const simultaneous = await Promise.all([
    call(relying, "/response", validBody, { origin: c.wallet }),
    call(relying, "/response", validBody, { origin: c.wallet }),
  ]);
  assert.deepEqual(simultaneous.map(response => response.status).sort(), [200, 409]);
  assert.equal(verifier.db.list("audit").filter(event => event.action === "presentation-accepted").length, 1);
  assert.equal(verifier.db.get("transaction", jar.state).used, true);
  assert.equal((await call(relying, "/response", validBody)).status, 409);
  assertSafeError(await call(relying, requestPath(fresh)), 410, "request_used", [jar.nonce, freshRequest.data, jar.state]);
  assertSafeError(await call(relying, "/qr/" + jar.state), 410, "request_used", [jar.nonce, freshRequest.data, jar.state]);
  const usedRecord = verifier.db.get("transaction", jar.state);
  verifier.db.put("transaction", jar.state, { ...usedRecord, exp: now() - 1 });
  assertSafeError(await call(relying, requestPath(fresh)), 410, "request_used", [jar.nonce, freshRequest.data, jar.state]);
  assert.equal((await call(relying, "/protected", undefined, { cookie: fresh.cookie })).status, 200);
  assert.equal((await call(relying, "/protected")).status, 401);
  assert.equal((await call(relying, "/api/presentation/" + jar.state)).status, 401);
  const differentBrowser = await newTransaction();
  assert.equal((await call(relying, "/api/presentation/" + jar.state, undefined, { cookie: differentBrowser.cookie })).status, 404);
  assert.equal((await call(relying, "/protected", undefined, { cookie: differentBrowser.cookie })).status, 403);
  const ownPoll = await call(relying, "/api/presentation/" + jar.state, undefined, { cookie: fresh.cookie });
  assert.equal(ownPoll.status, 200); assert.equal(ownPoll.data.done, true);

  const expired = await newTransaction();
  const expiredRecord = verifier.db.get("transaction", expired.data.id);
  verifier.db.put("transaction", expired.data.id, { ...expiredRecord, exp: now() - 1 });
  assertSafeError(await call(relying, requestPath(expired)), 410, "request_expired", [expiredRecord.nonce, expiredRecord.requestJwt, expired.data.id]);
  assertSafeError(await call(relying, "/qr/" + expired.data.id), 410, "request_expired", [expiredRecord.nonce, expiredRecord.requestJwt, expired.data.id]);
  assert.equal((await call(relying, "/response", { ...validBody, state: expired.data.id })).status, 409);
  assert.equal(verifier.db.get("transaction", expired.data.id).used, false);
});
