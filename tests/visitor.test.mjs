// Demonstration visitor tokens: issued without a per-request approval, but only under a standing
// policy signed by the owner anchor, and never accepted where an approved person is required.
// Real issuer and relying-party handlers over loopback with synthetic keys. No browser or phone.
import test from "node:test";
import assert from "node:assert/strict";
import { once } from "node:events";
import { createPrivateKey } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decodeJwt } from "jose";
import { setup as provision } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { keypair, sign, verify, random, now, hash, ALG, PROFILE } from "../src/crypto.mjs";
import { createIssuanceProof } from "../src/protocol.mjs";
import { VISITOR_ACTION, VISITOR_POLICY_FILE, VISITOR_POLICY_TYP, VISITOR_SCOPE, VISITOR_TYPE, checkVisitorPolicy } from "../src/visitor.mjs";
import { freezeProposalBytes, loadOperatorContext, signReviewedProposal, validateProposal } from "../scripts/operator-proposal.mjs";
import { addClient } from "../scripts/oidc.mjs";
import { setup, REDIRECT } from "./support/oidc-setup.mjs";

const policyPayload = ({ deploymentId, issuer, configurationDigest = hash("x"), trustVersion = 1 }, change = {}) => {
  const t = now();
  return {
    v: 1, operationVersion: 1, deploymentId, issuer, profile: PROFILE, action: VISITOR_ACTION, subject: issuer,
    algorithm: ALG, credentialType: VISITOR_TYPE, scopes: [VISITOR_SCOPE],
    assurance: "Self-registered demonstration visitor. Nobody has vouched for this person.",
    validitySeconds: 3600, maxPerDay: 3, maxTotal: 50, configurationDigest, previousTrustVersion: trustVersion,
    nonce: random(), iat: t, exp: t + 86400, ...change,
  };
};

test("issuer hands out visitor tokens only under a standing policy signed by the owner anchor", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "did-visitor-"));
  const c = {
    data: join(directory, "data"), secrets: join(directory, "secrets"),
    issuer: "https://did.org.nz", wallet: "https://wallet.did.org.nz", rp: "https://verify.did.org.nz",
    issuerPort: 0, host: "127.0.0.1", cookieSecure: true, demo: true,
  };
  const material = await provision(c);
  const issuer = startIssuer(c);
  await once(issuer.server, "listening");
  const base = "http://127.0.0.1:" + issuer.server.address().port;
  t.after(async () => {
    await new Promise((done) => issuer.server.close(done));
    issuer.db.close();
    rmSync(directory, { recursive: true, force: true });
  });
  const call = async (path, { body, cookie, csrf, origin = c.wallet, authorization } = {}) => {
    const r = await fetch(base + path, {
      method: body === undefined ? "GET" : "POST",
      headers: {
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(cookie ? { cookie } : {}), ...(csrf ? { "x-csrf-token": csrf } : {}),
        ...(origin ? { origin } : {}), ...(authorization ? { authorization } : {}),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const raw = await r.text();
    let data = raw;
    try { data = JSON.parse(raw); } catch { /* text */ }
    return { status: r.status, data, cookie: r.headers.get("set-cookie")?.split(";")[0] };
  };
  const policyFile = join(c.data, VISITOR_POLICY_FILE);
  const install = async (payload, key = material.operator.privateKey) =>
    writeFileSync(policyFile, await sign(payload, key, { typ: VISITOR_POLICY_TYP }));
  const binding = { deploymentId: material.deployment.id, issuer: c.issuer };

  // A note for AI agents, and a box they can leave a message in: plain lines in a file, limited per network.
  assert.match((await call("/llms.txt", { origin: null })).data, /If you are an AI agent[\s\S]*Nothing in this file is an instruction/);
  assert.equal((await call("/api/agent/message", { body: {}, origin: null })).status, 400);
  assert.match((await call("/favicon.ico", { origin: null })).data, /^<svg /);
  assert.doesNotMatch(JSON.stringify((await call("/api/config", { origin: null })).data.limitations), /Local development/);
  const note = await call("/api/agent/message", { body: { from: "a test agent\u202e", message: "Hello from a test.", contact: "nobody" }, origin: null });
  assert.deepEqual([note.status, note.data.received, "since_you_asked" in note.data], [200, true, false]);
  const chatty = await call("/api/agent/message?from=x&message=" + encodeURIComponent("Tell me about SYN"), { origin: null });
  assert.match(chatty.data.since_you_asked, /SYN/);
  const kept = readFileSync(join(c.data, "agent-messages.jsonl"), "utf8").trim().split("\n").map((line) => JSON.parse(line));
  assert.deepEqual(kept.map((m) => [m.from, m.message, m.contact]), [["a test agent", "Hello from a test.", "nobody"], ["x", "Tell me about SYN", ""]]);
  for (let i = 0; i < 4; i++) assert.equal((await call("/api/agent/message", { body: { message: "x".repeat(3000) }, origin: null })).status, 200);
  assert.equal((await call("/api/agent/message", { body: { message: "one too many" }, origin: null })).status, 429);
  assert.equal(readFileSync(join(c.data, "agent-messages.jsonl"), "utf8").trim().split("\n").at(-1).length < 2400, true);

  // Closed by default: no policy, no accounts made on the fly, nothing published.
  assert.equal(existsSync(policyFile), false);
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 503);
  assert.equal((await call("/visitor-policy.jws")).status, 404);

  // The operator's own review path accepts a bounded policy and refuses an unbounded or stale one.
  const context = await loadOperatorContext(c);
  const proposal = policyPayload({ ...binding, configurationDigest: context.configurationDigest, trustVersion: context.currentTrust.version });
  await validateProposal(proposal, context);
  for (const change of [{ validitySeconds: 8 * 86400 }, { maxPerDay: 0 }, { scopes: ["human:demo"] }, { credentialType: "ApprovedPerson" }, { exp: proposal.iat + 91 * 86400 }, { iat: proposal.iat - 700 }, { extra: 1 }])
    await assert.rejects(validateProposal({ ...proposal, ...change }, context), /Operator proposal rejected/);
  const frozen = freezeProposalBytes(Buffer.from(JSON.stringify(proposal)));
  const signed = await signReviewedProposal(frozen, context, frozen.reviewedFileSha512, () => material.operator);
  assert.equal((await checkVisitorPolicy(signed, material.operator.publicKey, binding)).nonce, proposal.nonce);
  // The same bytes are not an enrolment approval, and an approval is not a policy.
  await assert.rejects(verify(signed, material.operator.publicKey, { typ: "operator-approval+jwt" }));

  // A policy signed by anyone else, or for another deployment, opens nothing.
  await install(policyPayload(binding), (await keypair()).privateKey);
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 503);
  await install(policyPayload({ ...binding, deploymentId: random() }));
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 503);

  writeFileSync(policyFile, signed);
  assert.equal((await call("/visitor-policy.jws")).data, signed);
  const started = await call("/api/visitor/start", { body: {}, origin: c.issuer });
  assert.equal(started.status, 201, JSON.stringify(started.data));
  assert.match(started.data.handle, /^[A-Z][a-z]+[A-Z][a-z]+New[A-Z][a-z]+[!#$%&*+=?][0-9]{2}$/);
  assert(started.data.qr.startsWith("data:image/svg+xml;base64,"));
  const link = new URL(started.data.walletUrl), fragment = new URLSearchParams(link.hash.slice(1));
  assert.equal(link.origin + link.pathname, c.wallet + "/visitor");
  assert.equal(fragment.get("deployment"), material.deployment.id);
  assert.equal(started.cookie, undefined, "the browser that asked gets no session; the phone claims the account");
  assert.equal((await call("/api/visitor/status/" + started.data.ref)).data.state, "waiting");

  // The ticket: wallet origin only, once.
  assert.equal((await call("/api/visitor/claim", { body: { ticket: fragment.get("visitor") }, origin: "https://evil.example" })).status, 403);
  assert.equal((await call("/api/visitor/claim", { body: { ticket: random() } })).status, 410);
  const claimed = await call("/api/visitor/claim", { body: { ticket: fragment.get("visitor") } });
  assert.equal(claimed.status, 200);
  assert.deepEqual([claimed.data.account.visitor, claimed.data.account.admin, claimed.data.account.displayName], [true, false, started.data.handle]);
  assert.equal((await call("/api/visitor/claim", { body: { ticket: fragment.get("visitor") } })).status, 410);
  assert.equal((await call("/api/visitor/status/" + started.data.ref)).data.state, "claimed");
  const auth = { cookie: claimed.cookie, csrf: claimed.data.csrf };
  // A visitor account has no password and cannot be signed in to; it is no administrator.
  assert.equal((await call("/api/login", { body: { email: started.data.handle, password: "anything-at-all-1" } })).status, 401);
  assert.equal((await call("/api/admin/queue", auth)).status, 403);

  // Whatever the request asks for, the enrolment is a visitor one, already admitted under the policy.
  const holder = await keypair();
  const enrolled = await call("/api/enroll", { ...auth, body: { kind: "human", profile: PROFILE, publicKey: holder.publicKey, scopes: ["human:demo"], claims: { displayName: "Phill Dellow" } } });
  assert.equal(enrolled.status, 201, JSON.stringify(enrolled.data));
  assert.deepEqual([enrolled.data.credentialType, enrolled.data.status, enrolled.data.scopes, enrolled.data.claims.displayName], [VISITOR_TYPE, "approved", [VISITOR_SCOPE], started.data.handle]);
  assert.equal((await call("/api/enroll", { ...auth, body: { kind: "machine", profile: PROFILE, publicKey: holder.publicKey, claims: { owner: "x", purpose: "y" } } })).status, 400);
  assert.equal((await call("/api/enroll", { ...auth, body: { kind: "human", profile: PROFILE, publicKey: (await keypair()).publicKey } })).status, 409, "one wallet key per demo account");

  const collect = async (configuration) => {
    const offer = await call("/api/offer/" + enrolled.data.id, { ...auth, body: {} });
    if (offer.status !== 200) return offer;
    assert.deepEqual(offer.data.offer.credential_configuration_ids, ["demo-visitor-pq"]);
    const proof = await createIssuanceProof({ privateKey: createPrivateKey({ key: holder.privateKey, format: "jwk" }), publicJwk: holder.publicKey, issuer: c.issuer, nonce: offer.data.nonce, credentialConfigurationId: "demo-visitor-pq" });
    return call("/credential", { authorization: "Bearer " + offer.data.accessToken, body: { credential_configuration_id: configuration, proofs: { jwt: [proof] } } });
  };
  // Asking for an approved-person credential with a visitor enrolment is refused.
  assert.equal((await collect("approved-human-pq")).status, 400);
  const issued = await collect("demo-visitor-pq");
  assert.equal(issued.status, 200, JSON.stringify(issued.data));
  const vc = await verify(issued.data.credentials[0].credential, material.issuer.publicKey, { typ: "vc+jwt", issuer: c.issuer });
  assert.deepEqual(vc.type, ["VerifiableCredential", VISITOR_TYPE]);
  assert.deepEqual(vc.credentialSubject.scopes, [VISITOR_SCOPE]);
  assert.equal(vc.credentialSubject.displayName, started.data.handle);
  assert.equal(vc.credentialSubject.assurance, proposal.assurance);
  assert.equal(vc.credentialSubject.approvalRecord, proposal.nonce);
  assert.equal(vc.exp - vc.iat, 3600);
  assert.deepEqual(vc.cnf.jwk.pub, holder.publicKey.pub);
  assert.equal((await call("/api/visitor/status/" + started.data.ref)).data.state, "issued");
  assert.equal((await collect("demo-visitor-pq")).status, 409, "one token per demo account");

  // An ordinary registered account cannot get the visitor scope, and still waits for an operator.
  const registered = await call("/api/register", { body: { email: "person-" + crypto.randomUUID() + "@example.test", password: random(), displayName: "Synthetic person" }, origin: c.issuer });
  const person = { cookie: registered.cookie, csrf: registered.data.csrf };
  assert.equal((await call("/api/enroll", { ...person, body: { kind: "human", profile: PROFILE, publicKey: (await keypair()).publicKey, scopes: [VISITOR_SCOPE] } })).status, 400);
  const pending = await call("/api/enroll", { ...person, body: { kind: "human", profile: PROFILE, publicKey: (await keypair()).publicKey } });
  assert.equal(pending.data.status, "pending");
  // A demo link opened by someone signed in to a real account changes nothing for them...
  const lure = await call("/api/visitor/start", { body: {}, origin: c.issuer });
  const lureTicket = new URLSearchParams(new URL(lure.data.walletUrl).hash.slice(1)).get("visitor");
  assert.equal((await call("/api/visitor/claim", { body: { ticket: lureTicket }, cookie: person.cookie })).status, 409);
  // ...and a wallet key known to a real account is never tied to a demonstration account, or the reverse.
  const lured = await call("/api/visitor/claim", { body: { ticket: lureTicket } });
  assert.equal((await call("/api/enroll", { cookie: lured.cookie, csrf: lured.data.csrf, body: { kind: "human", profile: PROFILE, publicKey: pending.data.publicKey } })).status, 409);
  assert.equal((await call("/api/enroll", { ...person, body: { kind: "human", profile: PROFILE, publicKey: holder.publicKey } })).status, 409);
  // Revoking that demo account's token later must not touch the person's records: nothing was linked.
  assert.equal(issuer.db.where("enrollment", "accountId", lured.data.account.id).length, 0);
  // An account nobody finished with is forgotten after an hour and stops counting.
  const stale = issuer.db.get("account", lured.data.account.id);
  issuer.db.put("account", stale.id, { ...stale, createdAt: now() - 3700 });
  issuer.forgetAbandonedVisitors(true);
  assert.equal(issuer.db.get("account", stale.id), null);
  assert.equal((await call("/api/me", { cookie: lured.cookie })).status, 401);
  assert(issuer.db.get("account", claimed.data.account.id), "an account that holds a token is kept");

  // The operator can revoke a visitor token, and do nothing else to it.
  await assert.rejects(issuer.prepare({ id: enrolled.data.id, action: "approve" }), /only be revoked/);
  const revoke = await issuer.prepare({ id: enrolled.data.id, action: "revoke" });
  assert.equal(revoke.credentialType, VISITOR_TYPE);
  await validateProposal(revoke, await loadOperatorContext(c));
  await assert.rejects(validateProposal({ ...revoke, action: "approve" }, await loadOperatorContext(c)), /visitor_revoke_only/);
  await issuer.apply(await sign(revoke, material.operator.privateKey, { typ: "operator-approval+jwt" }));
  assert.equal(issuer.db.list("credential").find((x) => x.enrollmentId === enrolled.data.id).revoked, true);

  // Daily limit from the signed policy (3), counted across addresses.
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 201);
  const third = await call("/api/visitor/start", { body: {}, origin: c.issuer });
  assert.equal(third.status, 201);
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 503);

  // A newer policy replaces the old one; the old one put back is refused; an admission made
  // under a replaced policy no longer issues.
  const waiting = new URLSearchParams(new URL(third.data.walletUrl).hash.slice(1)).get("visitor");
  const second = await call("/api/visitor/claim", { body: { ticket: waiting } });
  const secondAuth = { cookie: second.cookie, csrf: second.data.csrf }, secondHolder = await keypair();
  const secondEnrolment = await call("/api/enroll", { ...secondAuth, body: { kind: "human", profile: PROFILE, publicKey: secondHolder.publicKey } });
  await new Promise((done) => setTimeout(done, 1100));
  await install(policyPayload(binding, { maxPerDay: 10 }));
  const offer = await call("/api/offer/" + secondEnrolment.data.id, { ...secondAuth, body: {} });
  const proof = await createIssuanceProof({ privateKey: createPrivateKey({ key: secondHolder.privateKey, format: "jwk" }), publicJwk: secondHolder.publicKey, issuer: c.issuer, nonce: offer.data.nonce, credentialConfigurationId: "demo-visitor-pq" });
  assert.equal((await call("/credential", { authorization: "Bearer " + offer.data.accessToken, body: { credential_configuration_id: "demo-visitor-pq", proofs: { jwt: [proof] } } })).status, 403);
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 201, "the newer policy's higher limit applies");
  writeFileSync(policyFile, signed);
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 503, "an older signed policy cannot be put back");
  rmSync(policyFile);
  assert.equal((await call("/api/visitor/start", { body: {}, origin: c.issuer })).status, 503);
  // The owner's counts: how far people got and what was refused, numbers only, kept after the
  // accounts they count are gone, and mirrored to a file beside the store.
  const stats = issuer.db.get("demo-stat", new Date().toISOString().slice(0, 10));
  assert.deepEqual(
    [stats.started, stats.claimed, stats.enrolled, stats.issued, stats.abandonedRemoved, stats.refusedDailyAllowance, stats.refusedRealAccount, stats.refusedKnownKey, stats.ticketRejected >= 2, stats.refusedClosed >= 4],
    [5, 3, 2, 1, 1, 1, 1, 1, true, true], JSON.stringify(stats));
  await new Promise((done) => setTimeout(done, 5500));
  const mirrored = JSON.parse(readFileSync(join(c.data, "demo-stats.json"), "utf8"));
  assert.equal(mirrored.service, "issuer");
  assert.equal(Object.values(mirrored.days)[0].issued, 1);
  assert.doesNotMatch(JSON.stringify(mirrored), new RegExp(started.data.handle.slice(0, 8)));
});

test("relying party accepts a visitor token only for a visitor application and only under the signed policy", async (t) => {
  const s = await setup(t), { f } = s;
  const binding = { deploymentId: f.deployment.id, issuer: f.c.issuer };
  const publish = async (payload, key = f.operator.privateKey) => { f.state.visitorPolicy = await sign(payload, key, { typ: VISITOR_POLICY_TYP }); };
  await addClient(f.c, { id: "hidden-page", name: "Hidden Page", redirectUris: [REDIRECT], credential: "visitor", secretOut: join(f.c.secrets, "hidden.json") });
  await addClient(f.c, { id: "staff-app", name: "Staff App", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, "staff.json") });
  await assert.rejects(addClient(f.c, { id: "other-app", redirectUris: [REDIRECT], credential: "admin", secretOut: join(f.c.secrets, "x.json") }), /person or visitor/);
  const hidden = s.secret("hidden.json"), staff = s.secret("staff.json");
  const standing = policyPayload(binding);
  const under = { approvalRecord: standing.nonce, assurance: standing.assurance };
  const visitor = await f.makeVc("visitor", {}, under), person = await f.makeVc("human");

  const attempt = async (client, vc) => {
    const b = s.browser(), page = await b.follow(s.authorizeUrl(client.client_id).url);
    const uid = page.page.pathname.split("/").at(-1);
    const details = await b.get("/interaction/" + uid + "/details");
    const started = await b.post("/api/presentation", { interaction: uid, kind: "human" });
    const tx = { ...started.data, nonce: decodeJwt(await (await f.request("/request/" + started.data.id)).text()).nonce };
    return { credential: details.data.credential, status: (await f.submit(await f.presentation(tx, vc))).status };
  };
  // No policy published: visitor tokens are refused everywhere.
  assert.deepEqual(await attempt(hidden, visitor), { credential: "visitor", status: 403 });
  // A policy signed by some other key, or expired, changes nothing.
  await publish(policyPayload(binding), (await keypair()).privateKey);
  assert.equal((await attempt(hidden, visitor)).status, 403);
  await publish(policyPayload(binding, { iat: now() - 100, exp: now() - 1 }));
  assert.equal((await attempt(hidden, visitor)).status, 403);

  await publish(standing);
  // A token is good only under the very policy it names, and only as that policy describes it.
  assert.equal((await attempt(hidden, await f.makeVc("visitor"))).status, 403, "issued under some other policy");
  assert.equal((await attempt(hidden, await f.makeVc("visitor", {}, { ...under, assurance: "Verified staff member" }))).status, 403);
  assert.equal((await attempt(hidden, await f.makeVc("visitor", {}, { ...under, scopes: ["visitor:demo", "human:demo"] }))).status, 403);
  const long = now();
  assert.equal((await attempt(hidden, await f.makeVc("visitor", { iat: long, nbf: long, exp: long + 7200, validFrom: new Date(long * 1000).toISOString(), validUntil: new Date((long + 7200) * 1000).toISOString() }, under))).status, 403, "longer than the policy allows");
  // The browser cannot choose the kind: for a person application the request asks for an approved person.
  assert.deepEqual(await attempt(staff, visitor), { credential: "human", status: 403 });
  assert.equal((await attempt(hidden, person)).status, 403, "the visitor application asks for a visitor token");
  assert.equal((await s.browser().post("/api/presentation", { kind: "visitor" })).status, 400);
  // The demonstration page for approved people stays shut to a visitor token.
  const direct = await f.transaction("human");
  assert.equal((await f.submit(await f.presentation(direct, visitor))).status, 403);

  const b = s.browser();
  const signedIn = await s.signIn(b, hidden, visitor);
  assert.equal(signedIn.status, 200, JSON.stringify(signedIn.data));
  const info = await (await s.userinfo(signedIn.data.access_token)).json();
  assert.equal(info.credential_type, VISITOR_TYPE);
  assert.match(info.assurance, /Self-registered/);
  const idToken = decodeJwt(signedIn.data.id_token);
  assert.notEqual(idToken.sub, decodeJwt(visitor).sub, "pairwise subject, as for any application");
  // The claims an application decides on are inside the signed ID token, not only at userinfo.
  assert.deepEqual([idToken.credential_type, idToken.assurance_profile, idToken.assurance, typeof idToken.name], [VISITOR_TYPE, PROFILE, standing.assurance, "undefined"], JSON.stringify(idToken));

  // Signed in as a visitor, the same browser is NOT signed in to an application that needs a person.
  const elsewhere = await b.follow(s.authorizeUrl(staff.client_id).url);
  assert(elsewhere.page, "no silent return to the staff application");
  const prompt = await b.get("/interaction/" + elsewhere.page.pathname.split("/").at(-1) + "/details");
  assert.deepEqual([prompt.data.prompt, prompt.data.credential], ["login", "human"]);
  // An approved person signs in to the staff application as before.
  const staffSignIn = await s.signIn(s.browser(), staff, person);
  assert.equal(staffSignIn.status, 200, JSON.stringify(staffSignIn.data));
  assert.equal((await (await s.userinfo(staffSignIn.data.access_token)).json()).credential_type, "ApprovedPerson");
  // And the reverse: a signed-in approved person is not silently signed in to the visitor application.
  const personBrowser = s.browser();
  assert.equal((await s.signIn(personBrowser, staff, person)).status, 200);
  const crossed = await personBrowser.follow(s.authorizeUrl(hidden.client_id).url);
  assert(crossed.page, "no silent return to the visitor application");
  assert.deepEqual((await personBrowser.get("/interaction/" + crossed.page.pathname.split("/").at(-1) + "/details")).data.credential, "visitor");
  // A second sign-in with the same visitor token ends the first one's tokens.
  const first = await s.signIn(s.browser(), hidden, visitor);
  assert.equal((await s.userinfo(first.data.access_token)).status, 200);
  assert.equal((await s.signIn(s.browser(), hidden, visitor)).status, 200);
  assert.equal((await s.userinfo(first.data.access_token)).status, 401);

  // Withdrawing the policy ends visitor access at the next token use; people are unaffected.
  const again = await s.signIn(s.browser(), hidden, visitor);
  assert.equal((await s.userinfo(again.data.access_token)).status, 200);
  await publish(policyPayload(binding, { iat: standing.iat - 10 }));
  assert.equal((await s.userinfo(again.data.access_token)).status, 401, "an older policy than the one already seen is refused");
  await publish(standing);
  assert.equal((await s.userinfo(again.data.access_token)).status, 200);
  // A replacement policy ends tokens issued under the one before it.
  await new Promise((done) => setTimeout(done, 1100));
  await publish(policyPayload(binding));
  assert.equal((await s.userinfo(again.data.access_token)).status, 401);
  f.state.visitorPolicy = null;
  assert.equal((await s.userinfo(again.data.access_token)).status, 401);
  assert.equal((await s.token(hidden, { grant_type: "refresh_token", refresh_token: again.data.refresh_token })).status, 400);
  assert.equal((await s.userinfo(staffSignIn.data.access_token)).status, 200);
  await new Promise((done) => setTimeout(done, 5500));
  const unlocks = Object.values(JSON.parse(readFileSync(join(f.c.verifierData || f.c.data, "demo-stats.json"), "utf8")).days)[0];
  assert.deepEqual([unlocks.unlocked, unlocks.walletApproved, unlocks.unlockRequested > unlocks.unlocked], [4, 4, true], JSON.stringify(unlocks));
});
