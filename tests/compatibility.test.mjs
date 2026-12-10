import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync } from "node:crypto";
import { SignJWT, importJWK, calculateJwkThumbprint, jwtVerify } from "jose";
import http from "node:http";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { sign, hash, random, now } from "../src/crypto.mjs";
import { serve } from "../src/http.mjs";
import {
  startCompatibilityIssuer,
  startCompatibilityVerifier,
  compatPublic,
  COMPAT_PROFILE,
} from "../src/compatibility.mjs";
import {
  createProtocol,
  nativeCallbacks,
  createIssuerMetadata,
  jwkSigner,
} from "../src/protocol.mjs";

test("compatibility public-key policy rejects PQ substitutions and private keys", () => {
  const pair = generateKeyPairSync("ec", { namedCurve: "P-256" }),
    jwk = pair.publicKey.export({ format: "jwk" });
  assert.equal(compatPublic(jwk).alg, "ES256");
  assert.throws(() => compatPublic({ ...jwk, d: "private" }));
  assert.throws(() => compatPublic({ ...jwk, alg: "ML-DSA-87" }));
  assert.throws(() =>
    compatPublic(
      generateKeyPairSync("ml-dsa-87").publicKey.export({ format: "jwk" }),
    ),
  );
});

test("approved classical issuance and presentation enforce binding, one use, separate access and revocation", async () => {
  const directory = mkdtempSync(join(tmpdir(), "did-compat-test-"));
  const c = {
    data: join(directory, "data"),
    secrets: join(directory, "secrets"),
    issuer: "https://issuer.example",
    wallet: "https://wallet.example",
    rp: "https://rp.example",
    issuerPort: 0,
    host: "127.0.0.1",
    noListen: true,
    demo: true,
    cookieSecure: false,
  };
  const material = await setup(c),
    root = startIssuer({ ...c, noListen: false }),
    issuer = startCompatibilityIssuer(c);
  const rootServer = root.server;
  await new Promise((r) =>
    rootServer.listening ? r() : rootServer.once("listening", r),
  );
  c.issuerInternal = "http://127.0.0.1:" + rootServer.address().port;
  const verifier = startCompatibilityVerifier(c);
  const server = serve(issuer.handler, { port: 0 }),
    rpServer = serve(verifier.handler, { port: 0 });
  await Promise.all([
    new Promise((r) => (server.listening ? r() : server.once("listening", r))),
    new Promise((r) =>
      rpServer.listening ? r() : rpServer.once("listening", r),
    ),
  ]);
  const issuerUrl = "http://127.0.0.1:" + server.address().port,
    rpUrl = "http://127.0.0.1:" + rpServer.address().port;
  const call = async (base, path, body, cookie) => {
    const r = await fetch(base + path, {
      method: body ? "POST" : "GET",
      headers: {
        "content-type": "application/json",
        ...(cookie ? { cookie } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    return {
      status: r.status,
      body: await r.json(),
      cookie: r.headers.get("set-cookie")?.split(";")[0],
    };
  };
  try {
    const holder = generateKeyPairSync("ec", { namedCurve: "P-256" }),
      publicKey = compatPublic(holder.publicKey.export({ format: "jwk" })),
      id = crypto.randomUUID();
    const enrollment = {
      id,
      accountId: "synthetic-account",
      subject: "urn:uuid:" + crypto.randomUUID(),
      kind: "human",
      profile: COMPAT_PROFILE,
      publicKey,
      holderThumbprint: await calculateJwkThumbprint(publicKey),
      status: "pending",
      claims: { displayName: "Synthetic unit-test holder" },
      scopes: ["compat:demo"],
    };
    root.db.put("enrollment", id, enrollment);
    const code = random();
    root.db.put("code", hash(code), { enrollmentId: id, exp: now() + 120 });
    const tokenBody = {
      grant_type: "urn:ietf:params:oauth:grant-type:pre-authorized_code",
      "pre-authorized_code": code,
    };
    assert.equal(
      (await call(issuerUrl, "/token", tokenBody)).status,
      403,
      "pending subject cannot issue",
    );
    const approval = await root.prepare({
      id,
      action: "approve",
      scopes: ["compat:demo"],
      validitySeconds: 3600,
    });
    await root.apply(
      await sign(approval, material.operator.privateKey, {
        typ: "operator-approval+jwt",
      }),
    );
    const grant = await call(issuerUrl, "/token", tokenBody);
    assert.equal(grant.status, 200);
    assert.equal(
      (await call(issuerUrl, "/token", tokenBody)).status,
      403,
      "pre-authorized code is one-use",
    );
    const nonce = (await call(issuerUrl, "/nonce", {})).body.c_nonce;
    const metadata = (
      await call(issuerUrl, "/.well-known/openid-credential-issuer")
    ).body;
    const callbacks = nativeCallbacks({
        privateKey: holder.privateKey,
        publicJwk: publicKey,
      }),
      client = createProtocol(callbacks).client;
    const issuerMetadata = createIssuerMetadata(
      metadata.credential_issuer,
      metadata.credential_configurations_supported,
    );
    const proof = (
      await client.createCredentialRequestJwtProof({
        signer: jwkSigner(publicKey),
        nonce,
        credentialConfigurationId: "approved-human-compat",
        issuerMetadata,
      })
    ).jwt;
    const credentialRequest = {
      credential_configuration_id: "approved-human-compat",
      proofs: { jwt: [proof] },
    };
    const issue = async (body) => {
      const r = await fetch(issuerUrl + "/credential", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer " + grant.body.access_token,
        },
        body: JSON.stringify(body),
      });
      return { status: r.status, body: await r.json() };
    };
    const responses = await Promise.all([
      issue(credentialRequest),
      issue(credentialRequest),
    ]);
    assert.equal(
      responses.filter((r) => r.status === 200).length,
      1,
      "concurrent duplicate issuance cannot both succeed",
    );
    const credential = responses.find((r) => r.status === 200).body
      .credentials[0].credential;
    const compatIssuerPublic = JSON.parse(
      readFileSync(join(c.data, "compatibility-public.json")),
    );
    const parsed = (
      await jwtVerify(
        credential,
        await importJWK(compatIssuerPublic, "ES256"),
        { algorithms: ["ES256"], typ: "vc+jwt" },
      )
    ).payload;
    assert.equal(parsed.credentialSubject.subjectId, enrollment.subject);
    assert.equal(parsed.credentialSubject.profile, COMPAT_PROFILE);
    assert(parsed.sub.startsWith("did:jwk:"));
    const transaction = await call(rpUrl, "/api/transaction");
    assert.equal(transaction.status, 200);
    assert.equal(
      (
        await call(
          rpUrl,
          "/protected/" + transaction.body.id,
          undefined,
          transaction.cookie,
        )
      ).status,
      403,
    );
    const tx = verifier.db.get("transaction", transaction.body.id);
    const vp = await new SignJWT({
      iat: now(),
      exp: now() + 120,
      aud: "did-org-nz-compat-rp",
      nonce: tx.nonce,
      vp: {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        type: ["VerifiablePresentation"],
        verifiableCredential: [credential],
      },
    })
      .setProtectedHeader({ alg: "ES256", typ: "JWT" })
      .sign(holder.privateKey);
    const response = {
      state: tx.state,
      vp_token: JSON.stringify({ identity: [vp] }),
    };
    const submissions = await Promise.all([
      call(rpUrl, "/response/" + tx.id, response),
      call(rpUrl, "/response/" + tx.id, response),
    ]);
    assert.equal(
      submissions.filter((r) => r.status === 200).length,
      1,
      JSON.stringify(submissions),
    );
    assert.equal(
      (await call(rpUrl, "/protected/" + tx.id, undefined, transaction.cookie))
        .status,
      200,
    );
    assert.equal(
      (await call(rpUrl, "/protected/" + tx.id)).status,
      403,
      "different browser session cannot use grant",
    );
    const revoke = await root.prepare({ id, action: "revoke" });
    await root.apply(
      await sign(revoke, material.operator.privateKey, {
        typ: "operator-approval+jwt",
      }),
    );
    assert.equal(
      (await call(rpUrl, "/protected/" + tx.id, undefined, transaction.cookie))
        .status,
      403,
      "revocation blocks existing session",
    );
  } finally {
    await Promise.all([
      new Promise((r) => server.close(r)),
      new Promise((r) => rpServer.close(r)),
      new Promise((r) => rootServer.close(r)),
    ]);
    root.db.close();
    issuer.db.close();
    verifier.db.close();
  }
});
