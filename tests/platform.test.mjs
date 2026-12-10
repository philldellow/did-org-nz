import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createPrivateKey } from "node:crypto";
import { decodeJwt } from "jose";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { startVerifier } from "../src/verifier.mjs";
import {
  keypair,
  sign,
  thumbprint,
  now,
  hash,
  random,
  PROFILE,
} from "../src/crypto.mjs";
import { createIssuanceProof } from "../src/protocol.mjs";
import { prepareKeyOperation, applyKeyOperation } from "../scripts/key-ops.mjs";
import { createBackup, restoreBackup } from "../scripts/backup.mjs";

test("live HTTP service integration: account -> PQ approval -> issuance -> human/machine access -> revocation", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "did-platform-"));
  const c = {
    data: join(root, "data"),
    secrets: join(root, "secrets"),
    issuer: "https://issuer.test",
    rp: "https://rp.test",
    wallet: "https://wallet.test",
    issuerPort: 0,
    rpPort: 0,
    host: "127.0.0.1",
    cookieSecure: true,
    demo: true,
  };
  const keys = await setup(c);
  const issuer = startIssuer(c);
  await once(issuer.server, "listening");
  const base = "http://127.0.0.1:" + issuer.server.address().port;
  c.issuerInternal = base;
  const rp = startVerifier(c);
  await once(rp.server, "listening");
  const relying = "http://127.0.0.1:" + rp.server.address().port;
  const owned = [issuer, rp];
  t.after(async () => {
    await Promise.all(owned.map((s) => new Promise((r) => s.server.close(r))));
    for (const s of owned) s.db.close();
    const target = resolve(root);
    assert(target.startsWith(resolve(tmpdir())));
    rmSync(target, { recursive: true, force: true });
  });
  const call = async (url, body, headers = {}) => {
    const res = await fetch(url, {
      method: body === undefined ? "GET" : "POST",
      headers: { "content-type": "application/json", ...headers },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return {
      status: res.status,
      data: res.headers.get("content-type")?.includes("application/json")
        ? await res.json()
        : await res.text(),
      cookie: res.headers.get("set-cookie")?.split(";")[0],
    };
  };
  const account = await call(base + "/api/register", {
    email: "synthetic@example.test",
    password: random(),
    displayName: "Synthetic Human",
  });
  assert.equal(account.status, 200);
  const auth = { cookie: account.cookie, "x-csrf-token": account.data.csrf };
  const holder = await keypair();
  assert.equal(
    (await call(base + "/api/admin/queue", undefined, auth)).status,
    403,
  );
  assert.equal(
    (
      await call(
        base + "/api/enroll",
        { kind: "human", profile: PROFILE, publicKey: holder.publicKey },
        { cookie: account.cookie },
      )
    ).status,
    403,
  );
  const e = await call(
    base + "/api/enroll",
    {
      kind: "human",
      profile: PROFILE,
      publicKey: holder.publicKey,
      claims: { displayName: "Synthetic Human" },
    },
    auth,
  );
  assert.equal(e.status, 201, JSON.stringify(e.data));
  assert.equal(
    (await call(base + "/api/offer/" + e.data.id, {}, auth)).status,
    403,
  );
  const operation = await issuer.prepare({
    id: e.data.id,
    action: "approve",
    assurance: "Synthetic operator reviewed enrollment key",
  });
  const changed = await sign(
    { ...operation, holderThumbprint: "attacker" },
    keys.operator.privateKey,
    { typ: "operator-approval+jwt" },
  );
  assert.equal(
    (await call(base + "/api/admin/apply", { approval: changed })).status,
    403,
  );
  const approval = await sign(operation, keys.operator.privateKey, {
    typ: "operator-approval+jwt",
  });
  assert.equal(
    (await call(base + "/api/admin/apply", { approval })).status,
    200,
  );
  assert.equal(
    (await call(base + "/api/admin/apply", { approval })).status,
    403,
  );
  const issue = async (enrollment, h) => {
    const offer = await call(base + "/api/offer/" + enrollment.id, {}, auth);
    assert.equal(offer.status, 200);
    const privateKey = createPrivateKey({ key: h.privateKey, format: "jwk" });
    const proof = await createIssuanceProof({
      privateKey,
      publicJwk: h.publicKey,
      issuer: c.issuer,
      nonce: offer.data.nonce,
      credentialConfigurationId:
        enrollment.kind === "human"
          ? "approved-human-pq"
          : "approved-machine-pq",
    });
    const body = {
      credential_configuration_id: "approved-" + enrollment.kind + "-pq",
      proofs: { jwt: [proof] },
    };
    const result = await call(base + "/credential", body, {
      authorization: "Bearer " + offer.data.accessToken,
    });
    assert.equal(result.status, 200, JSON.stringify(result.data));
    assert.equal(
      (
        await call(base + "/credential", body, {
          authorization: "Bearer " + offer.data.accessToken,
        })
      ).status,
      403,
    );
    return result.data.credentials[0].credential;
  };
  const vc = await issue(e.data, holder);
  assert.equal(decodeJwt(vc).cnf.jwk.pub, holder.publicKey.pub);
  const tx = await call(relying + "/api/presentation", {});
  assert.equal(tx.status, 201, JSON.stringify(tx.data));
  const request = decodeJwt(
    (await call(relying + "/request/" + tx.data.id)).data,
  );
  assert.equal((await call(relying + "/protected")).status, 401);
  const response = await sign(
    {
      iss: await thumbprint(holder.publicKey),
      aud: c.rp,
      nonce: request.nonce,
      iat: now(),
      exp: now() + 90,
      vp: {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        type: ["VerifiablePresentation"],
        holder: e.data.subject,
        verifiableCredential: [vc],
      },
    },
    holder.privateKey,
    { typ: "vp+jwt" },
  );
  const sent = await call(relying + "/response", {
    state: request.state,
    vp_token: { identity: [response] },
  });
  assert.equal(sent.status, 200, JSON.stringify(sent.data));
  assert.equal(
    (await call(relying + "/protected", undefined, { cookie: tx.cookie }))
      .status,
    200,
  );
  assert.equal(
    (
      await call(relying + "/protected", undefined, {
        cookie: "did_rp=copied-client-state",
      })
    ).status,
    401,
  );
  const rotate = await prepareKeyOperation(c, { action: "rotate" });
  await applyKeyOperation(
    c,
    await sign(rotate, keys.operator.privateKey, {
      typ: "operator-approval+jwt",
    }),
  );
  assert.equal(
    (await call(relying + "/protected", undefined, { cookie: tx.cookie }))
      .status,
    200,
    "Old unexpired VC must survive live issuer signing-key rotation and new status signer",
  );
  const machine = await keypair();
  const me = await call(
    base + "/api/enroll",
    {
      kind: "machine",
      profile: PROFILE,
      publicKey: machine.publicKey,
      claims: { owner: "Synthetic Human", purpose: "Read demo record" },
      scopes: ["records:read"],
    },
    auth,
  );
  assert.equal(me.status, 201);
  const mo = await issuer.prepare({ id: me.data.id, action: "approve" });
  await issuer.apply(
    await sign(mo, keys.operator.privateKey, { typ: "operator-approval+jwt" }),
  );
  const mvc = await issue(me.data, machine);
  assert.notEqual(
    JSON.parse(Buffer.from(mvc.split(".")[0], "base64url")).kid,
    JSON.parse(Buffer.from(vc.split(".")[0], "base64url")).kid,
    "New issuance must use the rotated signer without restarting issuer",
  );
  const mtx = await call(relying + "/api/presentation", {
    kind: "machine",
    scope: "records:read",
  });
  const mr = decodeJwt((await call(relying + "/request/" + mtx.data.id)).data);
  const mvp = await sign(
    {
      iss: await thumbprint(machine.publicKey),
      aud: c.rp,
      nonce: mr.nonce,
      iat: now(),
      exp: now() + 90,
      vp: {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        type: ["VerifiablePresentation"],
        holder: me.data.subject,
        verifiableCredential: [mvc],
      },
    },
    machine.privateKey,
    { typ: "vp+jwt" },
  );
  const granted = await call(relying + "/response", {
    state: mr.state,
    vp_token: { identity: [mvp] },
  });
  assert.equal(granted.status, 200, JSON.stringify(granted.data));
  const access = granted.data.access_token;
  assert(access);
  const dpop = await sign(
    {
      htm: "GET",
      htu: c.rp + "/api/records",
      iat: now(),
      jti: random(),
      ath: hash(access),
    },
    machine.privateKey,
    { typ: "dpop+jwt", jwk: true },
  );
  assert.equal(
    (
      await call(relying + "/api/records", undefined, {
        authorization: "DPoP " + access,
      })
    ).status,
    401,
  );
  assert.equal(
    (
      await call(relying + "/api/records", undefined, {
        authorization: "DPoP " + access,
        dpop,
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await call(relying + "/api/records", undefined, {
        authorization: "DPoP " + access,
        dpop,
      })
    ).status,
    409,
  );
  const revoke = await issuer.prepare({ id: e.data.id, action: "revoke" });
  await issuer.apply(
    await sign(revoke, keys.operator.privateKey, {
      typ: "operator-approval+jwt",
    }),
  );
  assert.equal(
    (await call(relying + "/protected", undefined, { cookie: tx.cookie }))
      .status,
    403,
  );
  const decommission = await issuer.prepare({
    id: me.data.id,
    action: "revoke",
  });
  await issuer.apply(
    await sign(decommission, keys.operator.privateKey, {
      typ: "operator-approval+jwt",
    }),
  );
  const proof2 = await sign(
    {
      htm: "GET",
      htu: c.rp + "/api/records",
      iat: now(),
      jti: random(),
      ath: hash(access),
    },
    machine.privateKey,
    { typ: "dpop+jwt", jwk: true },
  );
  assert.equal(
    (
      await call(relying + "/api/records", undefined, {
        authorization: "DPoP " + access,
        dpop: proof2,
      })
    ).status,
    403,
  );
  const backupFile = join(root, "recovery.enc"),
    backupSecret = random() + random();
  await createBackup(c, backupFile, backupSecret);
  const restoredConfig = {
    ...c,
    data: join(root, "restored"),
    secrets: join(root, "restored-keys"),
  };
  await restoreBackup(
    backupFile,
    backupSecret,
    backupFile + ".checkpoint.jws",
    join(c.data, "anchor.json"),
    restoredConfig.data,
    restoredConfig.secrets,
  );
  const restoredIssuer = startIssuer(restoredConfig);
  owned.push(restoredIssuer);
  await once(restoredIssuer.server, "listening");
  const restoredBase =
    "http://127.0.0.1:" + restoredIssuer.server.address().port;
  restoredConfig.issuerInternal = restoredBase;
  const restoredRp = startVerifier(restoredConfig);
  owned.push(restoredRp);
  await once(restoredRp.server, "listening");
  const restoredRelying =
    "http://127.0.0.1:" + restoredRp.server.address().port;
  assert.equal(
    (
      await call(restoredRelying + "/protected", undefined, {
        cookie: tx.cookie,
      })
    ).status,
    403,
    "Restoring cannot revive revoked human authority",
  );
  assert.equal(
    (
      await call(restoredRelying + "/api/records", undefined, {
        authorization: "DPoP " + access,
        dpop: proof2,
      })
    ).status,
    403,
    "Restoring cannot revive decommissioned machine grants",
  );
  const reissuedHolder = await keypair();
  const re = await call(
    restoredBase + "/api/enroll",
    {
      kind: "human",
      profile: PROFILE,
      publicKey: reissuedHolder.publicKey,
      claims: { displayName: "Synthetic restored holder" },
    },
    auth,
  );
  assert.equal(re.status, 201);
  assert.equal(
    re.data.subject,
    e.data.subject,
    "Holder loss/reissue must preserve subject identity",
  );
  assert.equal(
    (await call(restoredBase + "/api/offer/" + re.data.id, {}, auth)).status,
    403,
    "Recovery must not bypass reapproval",
  );
  const ro = await restoredIssuer.prepare({
    id: re.data.id,
    action: "approve",
  });
  await restoredIssuer.apply(
    await sign(ro, keys.operator.privateKey, { typ: "operator-approval+jwt" }),
  );
  assert.equal(
    (await call(restoredBase + "/api/offer/" + re.data.id, {}, auth)).status,
    200,
    "Restored original operator key retains explicit approval authority",
  );
  const replacementOffer = await call(
    restoredBase + "/api/offer/" + re.data.id,
    {},
    auth,
  );
  const replacementProof = await createIssuanceProof({
    privateKey: createPrivateKey({
      key: reissuedHolder.privateKey,
      format: "jwk",
    }),
    publicJwk: reissuedHolder.publicKey,
    issuer: c.issuer,
    nonce: replacementOffer.data.nonce,
  });
  const replacementResponse = await call(
    restoredBase + "/credential",
    {
      credential_configuration_id: "approved-human-pq",
      proofs: { jwt: [replacementProof] },
    },
    { authorization: "Bearer " + replacementOffer.data.accessToken },
  );
  assert.equal(
    replacementResponse.status,
    200,
    JSON.stringify(replacementResponse.data),
  );
  const replacementVc = replacementResponse.data.credentials[0].credential;
  const replacementTransaction = await call(
    restoredRelying + "/api/presentation",
    {},
  );
  assert.equal(replacementTransaction.status, 201);
  const replacementRequest = decodeJwt(
    (await call(restoredRelying + "/request/" + replacementTransaction.data.id))
      .data,
  );
  const replacementVp = await sign(
    {
      iss: await thumbprint(reissuedHolder.publicKey),
      aud: c.rp,
      nonce: replacementRequest.nonce,
      iat: now(),
      exp: now() + 90,
      vp: {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        type: ["VerifiablePresentation"],
        holder: re.data.subject,
        verifiableCredential: [replacementVc],
      },
    },
    reissuedHolder.privateKey,
    { typ: "vp+jwt" },
  );
  assert.equal(
    (
      await call(restoredRelying + "/response", {
        state: replacementRequest.state,
        vp_token: { identity: [replacementVp] },
      })
    ).status,
    200,
  );
  assert.equal(
    (
      await call(restoredRelying + "/protected", undefined, {
        cookie: replacementTransaction.cookie,
      })
    ).status,
    200,
    "New holder key must actually issue, present and gain access after restored operator reapproval",
  );
  assert.equal(
    (
      await call(restoredRelying + "/protected", undefined, {
        cookie: tx.cookie,
      })
    ).status,
    403,
    "Reissue must not revive the revoked old holder/session",
  );
});
