import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createPrivateKey } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve, sep } from "node:path";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { startWallet } from "../src/wallet-server.mjs";
import { startVerifier } from "../src/verifier.mjs";
import { keypair, sign, verify, thumbprint, random, now, PROFILE } from "../src/crypto.mjs";
import { createIssuanceProof } from "../src/protocol.mjs";

test("public HTTPS origins preserve explicit trust, CORS, approval, QR references and cross-device session binding", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "did-public-readiness-"));
  const c = {
    data: join(directory, "data"),
    verifierData: join(directory, "verifier-state"),
    secrets: join(directory, "secrets"),
    issuer: "https://did.org.nz",
    wallet: "https://wallet.did.org.nz",
    rp: "https://verify.did.org.nz",
    issuerPort: 0,
    walletPort: 0,
    rpPort: 0,
    host: "127.0.0.1",
    cookieSecure: true,
    demo: true,
  };
  const material = await setup(c);
  const issuer = startIssuer(c);
  await once(issuer.server, "listening");
  const issuerInternal = "http://127.0.0.1:" + issuer.server.address().port;
  c.issuerInternal = issuerInternal;
  const wallet = startWallet(c), rp = startVerifier(c);
  await Promise.all([once(wallet.server, "listening"), once(rp.server, "listening")]);
  const walletInternal = "http://127.0.0.1:" + wallet.server.address().port;
  const rpInternal = "http://127.0.0.1:" + rp.server.address().port;
  t.after(async () => {
    await Promise.all([issuer, wallet, rp].map((s) => new Promise((done) => s.server.close(done))));
    issuer.db.close(); rp.db.close();
    const target = resolve(directory);
    assert(target.startsWith(resolve(tmpdir()) + sep));
    rmSync(target, {recursive:true, force:true});
  });
  // Real HTTP application handlers behind a controlled fixture transport; public URLs remain HTTPS.
  // This test does not claim that a phone, DNS, Caddy, or browser cookie engine was exercised.
  const call = async (base, path, {body, cookie, csrf, origin, method} = {}) => {
    const response = await fetch(base + path, {
      method: method || (body === undefined ? "GET" : "POST"),
      headers: {
        ...(body === undefined ? {} : {"content-type":"application/json"}),
        ...(cookie ? {cookie} : {}),
        ...(csrf ? {"x-csrf-token":csrf} : {}),
        ...(origin ? {origin} : {}),
      },
      ...(body === undefined ? {} : {body:JSON.stringify(body)}),
    });
    const raw = await response.text();
    return {
      status:response.status,
      data:response.headers.get("content-type")?.includes("application/json") ? JSON.parse(raw) : raw,
      headers:response.headers,
      setCookie:response.headers.get("set-cookie"),
      cookie:response.headers.get("set-cookie")?.split(";")[0],
    };
  };
  const walletConfig = await call(walletInternal, "/api/config");
  assert.equal(walletConfig.data.issuer, c.issuer);
  assert.equal(walletConfig.data.wallet, c.wallet);
  assert.equal(walletConfig.data.rp, c.rp);
  assert.equal(walletConfig.data.syntheticDemo, true);
  assert.equal(walletConfig.data.issuerKey, undefined, "wallet must obtain authority from pinned signed trust, not configuration keys");
  const publicAnchor = await call(issuerInternal, "/public/owner-anchor.json", {origin:c.wallet});
  assert.equal(publicAnchor.status, 200);
  assert.equal(publicAnchor.data.kty, "AKP");
  assert.equal(publicAnchor.data.alg, "ML-DSA-87");
  assert.equal(typeof publicAnchor.data.pub, "string");
  assert.deepEqual(Object.keys(publicAnchor.data).sort(), ["alg", "kty", "pub"]);
  for (const forbidden of ["priv", "d", "seed", "privateKey", "password", "recoverySecret"])
    assert.equal(Object.hasOwn(publicAnchor.data, forbidden), false, "public download must contain only public key fields");
  assert.match(publicAnchor.headers.get("content-disposition"), /attachment; filename="did-org-nz-owner-anchor\.json"/);
  assert.equal(publicAnchor.headers.get("cache-control"), "no-store");
  const walletPage = await call(walletInternal, "/");
  assert.equal(walletPage.status, 200);
  assert(walletPage.data.includes('id="anchor-download"'), "phone needs the explicit public-file download affordance");
  assert.equal((await call(walletInternal, "/trust-setup.js")).status, 200, "the QR setup module must be served by the actual wallet route allowlist");
  const trustResponse = await call(issuerInternal, "/trust.jws", {origin:c.wallet});
  assert.equal(trustResponse.status, 200);
  assert.equal(trustResponse.headers.get("access-control-allow-origin"), c.wallet);
  assert.equal(trustResponse.headers.get("access-control-allow-credentials"), "true");
  const trust = await verify(trustResponse.data, material.operator.publicKey, {typ:"trust-bundle+jwt", issuer:material.deployment.id});
  assert.equal(trust.issuer, c.issuer);
  assert.equal(trust.verifier.id, c.rp);
  const preflight = await call(issuerInternal, "/api/enroll", {method:"OPTIONS", origin:c.wallet});
  assert.equal(preflight.status, 204);
  assert(preflight.headers.get("access-control-allow-headers").includes("x-csrf-token"));
  assert.equal((await call(issuerInternal, "/api/config", {origin:"https://evil.did.org.nz"})).status, 403);
  assert.equal((await call(issuerInternal, "/api/config", {origin:"http://wallet.did.org.nz"})).status, 403);
  const registration = await call(issuerInternal, "/api/register", {origin:c.issuer, body:{email:"public-fixture-"+crypto.randomUUID()+"@example.test",password:random(),displayName:"Synthetic phone holder",admin:true}});
  assert.equal(registration.status, 200);
  assert.equal(registration.data.account.admin, false, "public signup cannot bootstrap authority");
  assert.match(registration.cookie, /^__Host-did_account=/);
  assert.match(registration.setCookie, /; Secure/);
  assert.match(registration.setCookie, /; HttpOnly/);
  assert.match(registration.setCookie, /; SameSite=Strict/);
  assert(!/;\s*Domain=/i.test(registration.setCookie), "issuer cookie must stay host-only");
  const auth = {cookie:registration.cookie, csrf:registration.data.csrf, origin:c.wallet};
  assert.equal((await call(issuerInternal, "/api/admin/queue", auth)).status, 403);
  assert.equal((await call(issuerInternal, "/api/bootstrap", {body:{},...auth})).status, 404);
  const holder = await keypair();
  const enrollmentBody = {kind:"human",profile:PROFILE,publicKey:holder.publicKey,claims:{displayName:"Synthetic phone holder"},scopes:["human:demo"]};
  assert.equal((await call(issuerInternal, "/api/enroll", {cookie:auth.cookie, origin:c.wallet, body:enrollmentBody})).status,403);
  const enrollment = await call(issuerInternal, "/api/enroll", {...auth,body:enrollmentBody});
  assert.equal(enrollment.status,201);
  assert.equal((await call(issuerInternal,"/api/offer/"+enrollment.data.id,{...auth,body:{}})).status,403);
  const approval = await issuer.prepare({id:enrollment.data.id,action:"approve",validitySeconds:3600});
  await issuer.apply(await sign(approval,material.operator.privateKey,{typ:"operator-approval+jwt"}));
  const offer = await call(issuerInternal,"/api/offer/"+enrollment.data.id,{...auth,body:{}});
  assert.equal(offer.status,200);
  assert.equal(offer.data.offer.credential_issuer,c.issuer);
  const proof = await createIssuanceProof({privateKey:createPrivateKey({key:holder.privateKey,format:"jwk"}),publicJwk:holder.publicKey,issuer:c.issuer,nonce:offer.data.nonce});
  const issued = await fetch(issuerInternal+"/credential",{method:"POST",headers:{"content-type":"application/json",origin:c.wallet,authorization:"Bearer "+offer.data.accessToken},body:JSON.stringify({credential_configuration_id:"approved-human-pq",proofs:{jwt:[proof]}})});
  assert.equal(issued.status,200);const credential=(await issued.json()).credentials[0].credential;
  const vc=await verify(credential,material.issuer.publicKey,{typ:"vc+jwt",issuer:c.issuer});
  const transaction=await call(rpInternal,"/api/presentation",{body:{},origin:c.rp});
  assert.equal(transaction.status,201);
  assert.match(transaction.cookie,/^__Host-did_rp=/);
  assert.match(transaction.setCookie,/; Secure/);
  assert.match(transaction.setCookie,/; SameSite=Strict/);
  assert(!/;\s*Domain=/i.test(transaction.setCookie));
  const reference=new URL(transaction.data.request_uri),walletLink=new URL(transaction.data.walletUrl);
  assert.equal(reference.origin,c.rp);
  assert.match(reference.pathname,/^\/request\/[A-Za-z0-9_-]+$/);
  assert.equal(walletLink.origin,c.wallet);
  assert.equal(walletLink.searchParams.get("request_uri"),transaction.data.request_uri);
  assert(!/localhost|127\.0\.0\.1|:878[012]/.test(transaction.data.walletUrl));
  const qr=await call(rpInternal,transaction.data.qr);assert.equal(qr.status,200);assert(qr.data.includes("<svg"));
  const request=await call(rpInternal,reference.pathname,{origin:c.wallet});
  assert.equal(request.status,200);
  const jar=await verify(request.data,material.verifier.publicKey,{typ:"oauth-authz-req+jwt"});
  assert.equal(jar.client_id,c.rp);assert.equal(jar.response_uri,c.rp+"/response");
  assert.equal(jar.state,transaction.data.id);assert(jar.exp-now()<=120);
  const presentation=await sign({iss:await thumbprint(holder.publicKey),aud:c.rp,iat:now(),exp:now()+90,nonce:jar.nonce,vp:{"@context":["https://www.w3.org/ns/credentials/v2"],type:["VerifiablePresentation"],holder:vc.sub,verifiableCredential:[credential]}},holder.privateKey,{typ:"vp+jwt",jwk:true});
  const response={state:jar.state,vp_token:{identity:[presentation]}};
  assert.equal((await call(rpInternal,"/response",{origin:"https://evil.did.org.nz",body:response})).status,403);
  const phoneResponse=await call(rpInternal,"/response",{origin:c.wallet,body:response});
  assert.equal(phoneResponse.status,200,"phone response need not carry the desktop RP cookie");
  assert.equal(phoneResponse.setCookie,null,"presentation must not transfer the desktop access session onto the phone");
  const desktopPoll=await call(rpInternal,"/api/presentation/"+jar.state,{cookie:transaction.cookie,origin:c.rp});
  assert.equal(desktopPoll.status,200);assert.equal(desktopPoll.data.done,true);
  assert.equal((await call(rpInternal,"/protected",{cookie:transaction.cookie,origin:c.rp})).status,200);
  assert.notEqual((await call(rpInternal,"/protected",{origin:c.wallet})).status,200,"phone or copied QR alone cannot inherit the initiating desktop grant");
  assert.notEqual((await call(rpInternal,"/api/presentation/"+jar.state,{origin:c.wallet})).status,200);
});

test("public anchor attachment cannot serialize private material from an accidentally misconfigured anchor file", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "did-public-anchor-"));
  const c = {data:join(directory,"data"),secrets:join(directory,"keys"),issuer:"https://did.org.nz",wallet:"https://wallet.did.org.nz",rp:"https://verify.did.org.nz",issuerPort:0,host:"127.0.0.1",cookieSecure:true,demo:true};
  const material = await setup(c);
  // Disposable synthetic fixture only: ensure a public HTTP endpoint still serializes a public projection.
  writeFileSync(join(c.data,"anchor.json"),JSON.stringify(material.operator.privateKey),{mode:0o600});
  const issuer = startIssuer(c);
  await once(issuer.server,"listening");
  t.after(async()=>{await new Promise(done=>issuer.server.close(done));issuer.db.close();const target=resolve(directory);assert(target.startsWith(resolve(tmpdir())+sep));rmSync(target,{recursive:true,force:true});});
  const response = await fetch("http://127.0.0.1:"+issuer.server.address().port+"/public/owner-anchor.json");
  assert.equal(response.status,200);
  const publicAnchor = await response.json();
  assert.deepEqual(Object.keys(publicAnchor).sort(),["alg","kty","pub"]);
  for (const field of ["priv","d","seed","privateKey"])
    assert.equal(Object.hasOwn(publicAnchor,field),false,"private field must never appear in attachment");
  assert.equal(publicAnchor.pub,material.operator.publicKey.pub);
});
