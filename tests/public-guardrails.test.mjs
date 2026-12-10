import test from "node:test";
import assert from "node:assert/strict";
import { clientAddress } from "../src/http.mjs";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { once } from "node:events";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { keypair, sign, random, PROFILE } from "../src/crypto.mjs";
import { generateKeyPair, exportJWK } from "jose";
test("proxy client address is accepted only from the explicitly configured connector and must be one IP", () => {
  const r = (peer, value) => ({
    socket: { remoteAddress: peer },
    headers: { "cf-connecting-ip": value },
  });
  assert.equal(
    clientAddress(r("172.29.92.4", "198.51.100.9"), ["172.29.92.2"]),
    "172.29.92.4",
  );
  assert.equal(
    clientAddress(r("::ffff:172.29.92.2", "198.51.100.9"), ["172.29.92.2"]),
    "198.51.100.9",
  );
  assert.equal(
    clientAddress(r("172.29.92.2", "198.51.100.9, 203.0.113.9"), [
      "172.29.92.2",
    ]),
    "172.29.92.2",
  );
  assert.equal(
    clientAddress(r("172.29.92.2", "https://attacker.invalid"), [
      "172.29.92.2",
    ]),
    "172.29.92.2",
  );
  assert.equal(
    clientAddress(r("172.29.92.2", "2001:db8::1"), ["172.29.92.2"]),
    "2001:db8::1",
  );
});
async function issuerFixture(t, limits = {}) {
  const directory = mkdtempSync(join(tmpdir(), "did-public-caps-"));
  const c = {
    data: join(directory, "data"),
    secrets: join(directory, "keys"),
    issuer: "https://did.org.nz",
    wallet: "https://wallet.did.org.nz",
    rp: "https://verify.did.org.nz",
    host: "127.0.0.1",
    issuerPort: 0,
    cookieSecure: true,
    demo: true,
  };
  const keys = await setup(c);
  const values = {
      MAX_ACCOUNTS: "2",
      MAX_PENDING_PER_ACCOUNT: "1",
      MAX_PENDING_ENROLLMENTS: "2",
      MAX_ENROLLMENTS_PER_ACCOUNT: "2",
      ...limits,
    },
    old = {};
  for (const [k, v] of Object.entries(values)) {
    old[k] = process.env[k];
    process.env[k] = v;
  }
  const issuer = startIssuer(c);
  for (const k of Object.keys(values))
    if (old[k] === undefined) delete process.env[k];
    else process.env[k] = old[k];
  await once(issuer.server, "listening");
  const base = "http://127.0.0.1:" + issuer.server.address().port;
  t.after(async () => {
    await new Promise((r) => issuer.server.close(r));
    issuer.db.close();
    assert(resolve(directory).startsWith(resolve(tmpdir()) + sep));
    rmSync(directory, { recursive: true, force: true });
  });
  const call = async (path, body, headers = {}) => {
    const r = await fetch(base + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return {
      status: r.status,
      body: await r.json(),
      cookie: r.headers.get("set-cookie")?.split(";")[0],
    };
  };
  return { issuer, keys, call };
}
test("public lab bounds permanent accounts and pending/per-account enrollments without granting authority", async (t) => {
  const { issuer, keys, call } = await issuerFixture(t);
  const a = await call("/api/register", {
    email: "synthetic1@example.test",
    password: random(),
    displayName: "Synthetic",
  });
  assert.equal(a.status, 200);
  assert.match(a.cookie, /^__Host-did_account=/);
  assert.equal(
    (
      await call("/api/register", {
        email: "synthetic2@example.test",
        password: random(),
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await call("/api/register", {
        email: "synthetic3@example.test",
        password: random(),
      })
    ).status,
    503,
  );
  assert.equal(issuer.db.list("account").length, 2);
  const holder = await keypair(),
    auth = { cookie: a.cookie, "x-csrf-token": a.body.csrf },
    body = { kind: "human", profile: PROFILE, publicKey: holder.publicKey };
  const first = await call("/api/enroll", body, auth);
  assert.equal(first.status, 201);
  assert.equal((await call("/api/enroll", body, auth)).status, 200);
  const otherHolder = await keypair();
  const compatHolder = await generateKeyPair("ES256", { extractable: true });
  for (const distinctRequest of [
    { ...body, claims: { displayName: "Different pending request" } },
    { ...body, publicKey: otherHolder.publicKey },
    { ...body, scopes: [] },
    {
      ...body,
      profile: "wallet-interop-v1",
      publicKey: { ...await exportJWK(compatHolder.publicKey), alg: "ES256" },
    },
  ])
    assert.equal((await call("/api/enroll", distinctRequest, auth)).status, 429);
  assert.equal(issuer.db.list("enrollment").length, 1);
  const approve = async (e) => {
    const op = await issuer.prepare({ id: e.body.id, action: "approve" });
    await issuer.apply(
      await sign(op, keys.operator.privateKey, {
        typ: "operator-approval+jwt",
      }),
    );
  };
  await approve(first);
  const second = await call("/api/enroll", {
    ...body, claims: { displayName: "Second approved request" },
  }, auth);
  assert.equal(second.status, 201);
  await approve(second);
  assert.equal((await call("/api/enroll", {
    ...body, claims: { displayName: "Third distinct request" },
  }, auth)).status, 429);
  assert.equal(issuer.db.list("credential").length, 0);
  const anchor = await call("/public/owner-anchor.json");
  assert.equal(anchor.status, 200);
  assert.equal(anchor.body.pub, keys.operator.publicKey.pub);
  assert.equal(anchor.body.priv, undefined);
  const logout = await call("/api/logout", {}, auth);
  assert.equal(logout.status, 200);
  assert.match(logout.cookie, /^__Host-did_account=/);
  assert.equal(
    (await call("/api/me", undefined, { cookie: a.cookie })).status,
    401,
  );
});

test("concurrent identical pending enrollment requests reuse one row and audit without reusing authority", async (t) => {
  const { issuer, keys, call } = await issuerFixture(t, {
    MAX_PENDING_PER_ACCOUNT: "8",
    MAX_PENDING_ENROLLMENTS: "16",
    MAX_ENROLLMENTS_PER_ACCOUNT: "10",
  });
  const a = await call("/api/register", {
    email: "synthetic-idempotency@example.test",
    password: random(),
    displayName: "Synthetic",
  });
  const holder = await keypair();
  const auth = { cookie: a.cookie, "x-csrf-token": a.body.csrf };
  const body = { kind: "human", profile: PROFILE, publicKey: holder.publicKey };
  const submitted = await Promise.all([
    call("/api/enroll", body, auth),
    call("/api/enroll", body, auth),
  ]);
  assert.deepEqual(submitted.map((r) => r.status).sort(), [200, 201]);
  assert.equal(submitted[0].body.id, submitted[1].body.id);
  assert.deepEqual(submitted[0].body, submitted[1].body);
  assert.equal(submitted[0].body.status, "pending");
  assert.equal(submitted[0].body.approval, undefined);
  assert.equal(issuer.db.list("enrollment").length, 1);
  const requestAudit = () => issuer.db.list("audit").filter((x) => x.action === "enrollment-requested");
  assert.equal(requestAudit().length, 1);
  // Normalize claims/defaults and redundant scopes before deciding equivalence.
  const normalized = await call("/api/enroll", {
    ...body, claims: { displayName: "Synthetic" },
    scopes: ["human:demo", "human:demo"],
  }, auth);
  assert.equal(normalized.status, 200);
  assert.equal(normalized.body.id, submitted[0].body.id);
  assert.equal(requestAudit().length, 1);

  const otherKey = await keypair();
  const classical = await generateKeyPair("ES256", { extractable: true });
  const changed = [];
  for (const request of [
    { ...body, claims: { displayName: "A changed claim" } },
    { ...body, publicKey: otherKey.publicKey },
    { ...body, scopes: [] },
    { ...body, profile: "wallet-interop-v1", publicKey: { ...await exportJWK(classical.publicKey), alg: "ES256" } },
    { ...body, kind: "machine", claims: { owner: "Synthetic", purpose: "Test read-only access" } },
  ]) {
    const result = await call("/api/enroll", request, auth);
    assert.equal(result.status, 201, JSON.stringify(result.body));
    assert.equal(result.body.status, "pending");
    assert.equal(result.body.approval, undefined);
    changed.push(result.body.id);
  }
  assert.equal(new Set([submitted[0].body.id, ...changed]).size, 6);
  assert.equal(issuer.db.list("enrollment").length, 6);
  assert.equal(requestAudit().length, 6);
  assert.equal(issuer.db.list("approval").length, 0);
  assert.equal(issuer.db.list("credential").length, 0);

  const otherAccount = await call("/api/register", {
    email: "synthetic-other-account@example.test", password: random(), displayName: "Synthetic",
  });
  const separate = await call("/api/enroll", body, {
    cookie: otherAccount.cookie, "x-csrf-token": otherAccount.body.csrf,
  });
  assert.equal(separate.status, 201);
  assert.notEqual(separate.body.id, submitted[0].body.id);
  assert.notEqual(separate.body.accountId, submitted[0].body.accountId);

  // An approved enrollment is never reused as a new request's approval.
  const op = await issuer.prepare({ id: submitted[0].body.id, action: "approve" });
  await issuer.apply(await sign(op, keys.operator.privateKey, { typ: "operator-approval+jwt" }));
  const afterApproval = await call("/api/enroll", body, auth);
  assert.equal(afterApproval.status, 201);
  assert.notEqual(afterApproval.body.id, submitted[0].body.id);
  assert.equal(afterApproval.body.status, "pending");
  assert.equal(afterApproval.body.approval, undefined);
});
