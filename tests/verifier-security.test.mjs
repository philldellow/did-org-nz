import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { decodeJwt } from "jose";
import {
  keypair,
  sign,
  thumbprint,
  now,
  random,
  hash,
  ALG,
  PROFILE,
} from "../src/crypto.mjs";
import { startVerifier } from "../src/verifier.mjs";

import { fixture } from "./support/verifier-fixture.mjs";

test("human access requires session binding, atomic PQ presentation, fresh status and current anchored trust", async (t) => {
  const f = await fixture(t);
  assert.equal((await f.request("/protected")).status, 401);
  const tx = await f.transaction();
  const vc = await f.makeVc();
  const body = await f.presentation(tx, vc);
  const responses = await Promise.all([f.submit(body), f.submit(body)]);
  assert.deepEqual(responses.map((r) => r.status).sort(), [200, 409]);
  assert.equal(
    (await f.request("/protected", { headers: { cookie: tx.cookie } })).status,
    200,
  );
  assert.equal((await f.request("/api/presentation/" + tx.id)).status, 401);
  const other = await f.transaction();
  assert.equal(
    (
      await f.request("/api/presentation/" + tx.id, {
        headers: { cookie: other.cookie },
      })
    ).status,
    404,
  );
  f.state.revoked = true;
  assert.equal(
    (await f.request("/protected", { headers: { cookie: tx.cookie } })).status,
    403,
  );
  f.state.revoked = false;
  f.state.statusUnavailable = true;
  assert.equal(
    (await f.request("/protected", { headers: { cookie: tx.cookie } })).status,
    503,
  );
  f.state.statusUnavailable = false;
  f.state.statusAge = 61;
  assert.notEqual(
    (await f.request("/protected", { headers: { cookie: tx.cookie } })).status,
    200,
  );
  f.state.statusAge = 0;
  f.state.trust = await sign(
    {
      ...f.bundle,
      version: 2,
      keys: [{ ...f.bundle.keys[0], compromised: true }],
    },
    f.operator.privateKey,
    { typ: "trust-bundle+jwt" },
  );
  assert.equal(
    (await f.request("/protected", { headers: { cookie: tx.cookie } })).status,
    403,
  );
  f.state.trust = f.state.initialTrust;
  const rollback = await f.request("/protected", {
    headers: { cookie: tx.cookie },
  });
  assert.equal(rollback.status, 403);
  assert.match((await rollback.json()).error, /rollback/i);
});

test("wrong holder, audience, nonce, profile, status URL and expired transactions fail closed", async (t) => {
  const f = await fixture(t),
    foreign = await keypair();
  for (const change of [
    { nonce: "different" },
    { aud: "https://evil.example" },
    { exp: now() - 35 },
    { iat: now() + 35 },
    { iat: now() - 155 },
  ]) {
    const tx = await f.transaction(),
      vc = await f.makeVc();
    assert.notEqual(
      (await f.submit(await f.presentation(tx, vc, change))).status,
      200,
    );
  }
  // A phone's clock is rarely the server's to the second: up to 30 seconds either way is accepted.
  // With no allowance, the first attended demonstration failed on a 4-second difference.
  for (const change of [
    { iat: now() + 20, exp: now() + 110 },
    { iat: now() - 100, exp: now() - 10 },
  ]) {
    const tx = await f.transaction(),
      vc = await f.makeVc();
    const accepted = await f.submit(await f.presentation(tx, vc, change));
    assert.equal(accepted.status, 200, JSON.stringify(change));
  }
  const tx = await f.transaction(),
    vc = await f.makeVc();
  assert.notEqual(
    (await f.submit(await f.presentation(tx, vc, {}, foreign))).status,
    200,
  );
  const compatible = await f.makeVc("human", {
    credentialSubject: {
      id: "urn:uuid:no",
      profile: "wallet-interop-classical-v1",
      scopes: ["human:demo"],
      assurance: "test",
      approvalRecord: random(),
    },
  });
  assert.notEqual(
    (await f.submit(await f.presentation(await f.transaction(), compatible)))
      .status,
    200,
  );
  const ssrf = await f.makeVc("human", {
    credentialStatus: {
      id: "http://169.254.169.254/latest/meta-data",
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: "0",
      statusListCredential: "http://169.254.169.254/latest/meta-data",
    },
  });
  assert.notEqual(
    (await f.submit(await f.presentation(await f.transaction(), ssrf))).status,
    200,
  );
  const expired = await f.transaction();
  f.rp.db.put("transaction", expired.id, {
    ...f.rp.db.get("transaction", expired.id),
    exp: now() - 1,
  });
  assert.equal((await f.submit(await f.presentation(expired, vc))).status, 409);
});

test("machine access enforces RFC9449 holder, request, token and replay binding and live revocation", async (t) => {
  const f = await fixture(t),
    tx = await f.transaction("machine"),
    vc = await f.makeVc("machine");
  const r = await f.submit(await f.presentation(tx, vc)),
    result = await r.json();
  assert.equal(r.status, 200, JSON.stringify(result));
  assert.equal(result.token_type, "DPoP");
  const headers = { authorization: "DPoP " + result.access_token };
  assert.equal((await f.request("/api/records", { headers })).status, 401);
  const proof = async (change = {}, key = f.holder) =>
    sign(
      {
        jti: random(),
        iat: now(),
        htm: "GET",
        htu: f.c.rp + "/api/records",
        ath: hash(result.access_token),
        ...change,
      },
      key.privateKey,
      { typ: "dpop+jwt", jwk: true },
    );
  const dpop = await proof();
  assert.equal(
    (await f.request("/api/records", { headers: { ...headers, dpop } })).status,
    200,
  );
  assert.equal(
    (await f.request("/api/records", { headers: { ...headers, dpop } })).status,
    409,
  );
  for (const change of [
    { htm: "POST" },
    { htu: "https://evil.example/api/records" },
    { ath: hash("another-token") },
    { iat: now() - 61 },
  ])
    assert.equal(
      (
        await f.request("/api/records", {
          headers: { ...headers, dpop: await proof(change) },
        })
      ).status,
      403,
    );
  assert.equal(
    (
      await f.request("/api/records", {
        headers: { ...headers, dpop: await proof({}, await keypair()) },
      })
    ).status,
    403,
  );
  assert.equal(
    (
      await f.request("/api/admin", {
        method: "POST",
        headers: { ...headers, dpop: await proof() },
      })
    ).status,
    403,
  );
  f.state.revoked = true;
  assert.equal(
    (
      await f.request("/api/records", {
        headers: { ...headers, dpop: await proof() },
      })
    ).status,
    403,
  );
});
