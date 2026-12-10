// OpenID Connect provider mounted in the relying party: real startVerifier, real library,
// synthetic issuer and keys over loopback. The wallet is simulated by signing the presentation.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { jwtVerify, createLocalJWKSet, decodeProtectedHeader, decodeJwt } from "jose";
import { fixture } from "./support/verifier-fixture.mjs";
import { rotateProviderKeys, initProviderKeys, addClient, listClients, removeClient, registrationToken, revokeRegistrationTokens } from "../scripts/oidc.mjs";

import { setup, b64, REDIRECT } from "./support/oidc-setup.mjs";

test("provider is absent unless enabled, and refuses to start without provisioned keys", async (t) => {
  const off = await fixture(t);
  assert.equal(off.rp.oidcReady, null);
  assert.equal((await off.request("/oidc/.well-known/openid-configuration")).status, 404);
  assert.equal((await off.request("/interaction/aaaaaaaaaaaaaaaaaaaaa/details")).status, 404);
  const { loadProviderKeys } = await import("../src/provider.mjs");
  assert.throws(() => loadProviderKeys(off.c.secrets), /not provisioned/);
});

test("registered applications sign people in through a wallet presentation and receive standard tokens", async (t) => {
  const s = await setup(t),
    { f } = s;
  await assert.rejects(initProviderKeys(f.c), /already exist/);
  const discovery = await (await f.request("/oidc/.well-known/openid-configuration")).json();
  assert.equal(discovery.issuer, s.issuer);
  for (const name of ["authorization_endpoint", "token_endpoint", "jwks_uri", "userinfo_endpoint", "registration_endpoint", "end_session_endpoint", "revocation_endpoint"])
    assert(discovery[name].startsWith(s.issuer + "/"), name + " is under the configured public issuer");
  assert.deepEqual([...discovery.id_token_signing_alg_values_supported].sort(), ["ES256", "ML-DSA-87"]);
  assert.deepEqual(discovery.response_types_supported, ["code"]);
  const published = await (await f.request("/oidc/jwks")).json();
  assert.deepEqual(published.keys.map((k) => k.kty).sort(), ["AKP", "EC"]);
  assert(published.keys.every((k) => !("priv" in k) && !("d" in k)));
  const keyset = createLocalJWKSet(published);
  // A forged Host / forwarded header cannot move the issuer.
  const spoofed = await (await f.request("/oidc/.well-known/openid-configuration", { headers: { "x-forwarded-host": "evil.test", "x-forwarded-proto": "http" } })).json();
  assert.equal(spoofed.issuer, s.issuer);
  assert(spoofed.token_endpoint.startsWith(s.issuer + "/"));

  // Operator registers a post-quantum and a classical application; secrets go to files only.
  const added = await addClient(f.c, { id: "strict-app", name: "Strict App", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, "strict-app.json") });
  assert.equal(added.tokenAlgorithm, "ML-DSA-87");
  assert(!JSON.stringify(added).includes(s.secret("strict-app.json").client_secret));
  await addClient(f.c, { id: "compat-app", name: "Compat App", redirectUris: [REDIRECT], profile: "classical", secretOut: join(f.c.secrets, "compat-app.json") });
  await assert.rejects(addClient(f.c, { id: "strict-app", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, "again.json") }), /already exists/);
  await assert.rejects(addClient(f.c, { id: "plain-http", redirectUris: ["http://app.example.test/cb"], secretOut: join(f.c.secrets, "http.json") }));
  await assert.rejects(addClient(f.c, { id: "no-secret-file", redirectUris: [REDIRECT] }), /never printed/);
  assert.deepEqual((await listClients(f.c)).map((c) => [c.clientId, c.tokenAlgorithm]), [["compat-app", "ES256"], ["strict-app", "ML-DSA-87"]]);
  const strict = s.secret("strict-app.json"),
    compat = s.secret("compat-app.json");

  // The interaction page, then the guarded steps.
  const vc = await f.makeVc(),
    sub = decodeJwt(vc).sub,
    b = s.browser();
  const a = s.authorizeUrl("strict-app");
  const first = await b.follow(a.url);
  assert.equal(first.status, 200);
  assert.match(await first.response.text(), /Sign in with your wallet/);
  const uid = first.page.pathname.split("/").at(-1);
  const details = await b.get("/interaction/" + uid + "/details");
  assert.deepEqual([details.data.prompt, details.data.application, details.data.tokenAlgorithm], ["login", "Strict App", "ML-DSA-87"]);
  // No wallet sign-in yet; a browser without the interaction cookie; a cross-site POST.
  assert.equal((await b.post("/interaction/" + uid + "/login")).status, 401);
  assert.equal((await s.browser().get("/interaction/" + uid + "/details")).status, 410);
  const crossSite = await b.call(f.origin + "/interaction/" + uid + "/login", { method: "POST", headers: { "content-type": "application/json", origin: "https://evil.test" }, body: "{}" });
  assert.equal(crossSite.status, 403);
  // A wallet sign-in made for the demo page, or for another interaction, cannot complete this one.
  assert.equal(await s.walletSignIn(b, uid, vc, {}), undefined, "the demo page gets no code");
  assert.equal((await b.post("/interaction/" + uid + "/login", { code: "000000" })).status, 403);
  // A presentation for an interaction that does not exist is refused, not collected.
  const dead = await b.post("/api/presentation", { interaction: "another-interaction-000" });
  const deadTx = { ...dead.data, nonce: decodeJwt(await (await f.request("/request/" + dead.data.id)).text()).nonce };
  assert.equal((await f.submit(await f.presentation(deadTx, vc))).status, 410);
  const other = s.browser(), elsewhere = await other.follow(s.authorizeUrl(strict.client_id).url);
  const otherCode = await s.walletSignIn(b, elsewhere.page.pathname.split("/").at(-1), vc);
  assert.equal((await b.post("/interaction/" + uid + "/login", { code: otherCode.code })).status, 403);
  assert.equal((await b.post("/api/presentation", { interaction: "bad uid!" })).status, 400);
  // Consent cannot be given before sign-in.
  assert.equal((await b.post("/interaction/" + uid + "/consent", { allow: true })).status, 409);
  // QR swapping: the browser that started the sign-in cannot finish it without the code that
  // only the approving wallet was told. Three wrong codes end that wallet sign-in.
  const swapped = await s.walletSignIn(b, uid, vc);
  assert.match(swapped.code, /^[0-9]{6}$/);
  assert.equal(swapped.application, "Strict App");
  const wrong = swapped.code === "111111" ? "222222" : "111111";
  assert.equal((await b.post("/interaction/" + uid + "/login")).status, 403);
  assert.equal((await b.post("/interaction/" + uid + "/login", { code: wrong })).status, 403);
  assert.equal((await b.post("/interaction/" + uid + "/login", { code: [swapped.code] })).status, 403);
  assert.equal((await b.post("/interaction/" + uid + "/login", { code: swapped.code })).status, 401, "locked after three wrong codes");
  assert.equal(f.rp.db.list("audit").filter((e) => e.action === "oidc-login").length, 0);
  // The genuine sign-in. Until it is used, the presentation opens nothing else.
  const shown = await s.walletSignIn(b, uid, vc);
  assert.equal((await b.call(f.origin + "/protected")).status, 403);
  // The wallet origin may call the presentation API but not the provider.
  const fromWallet = await b.call(f.origin + "/interaction/" + uid + "/login", { method: "POST", headers: { "content-type": "application/json", origin: f.c.wallet }, body: "{}" });
  assert.equal(fromWallet.status, 403);
  // One wrong attempt (reported by code, for the page) does not spoil the right one.
  const slip = await b.post("/interaction/" + uid + "/login", { code: shown.code === "111111" ? "222222" : "111111" });
  assert.deepEqual([slip.status, slip.data.errorCode], [403, "confirmation_wrong"]);
  assert.equal((await b.call(f.origin + "/interaction/" + uid + "/login", { method: "POST", headers: { "content-type": "application/json", origin: f.origin }, body: "null" })).status, 403);
  assert(!JSON.stringify(f.rp.db.list("audit")).includes(shown.code), "the code is never audited");
  const loggedIn = await b.post("/interaction/" + uid + "/login", { code: shown.code });
  assert.equal(loggedIn.status, 200, JSON.stringify(loggedIn.data));
  // The presentation was consumed: no replay, and it did not open the demo's protected page.
  assert.equal((await b.post("/interaction/" + uid + "/login")).status, 401);
  assert.equal((await b.call(f.origin + "/protected")).status, 401);
  const consentPage = await b.follow(loggedIn.data.redirect);
  const consentUid = consentPage.page.pathname.split("/").at(-1);
  const consent = await b.get("/interaction/" + consentUid + "/details");
  assert.equal(consent.data.prompt, "consent");
  assert.deepEqual(consent.data.scopes, ["openid", "profile", "offline_access"]);
  assert.equal((await b.post("/interaction/" + consentUid + "/consent", { allow: false })).status, 409);
  const allowed = await b.post("/interaction/" + consentUid + "/consent", { allow: true });
  const back = await b.follow(allowed.data.redirect);
  assert.equal(back.returned.searchParams.get("state"), a.state);
  const tokens = await s.token(strict, { grant_type: "authorization_code", code: back.returned.searchParams.get("code"), redirect_uri: REDIRECT, code_verifier: a.verifier });
  assert.equal(tokens.status, 200, JSON.stringify(tokens.data));
  assert.equal(decodeProtectedHeader(tokens.data.id_token).alg, "ML-DSA-87");
  const id = await jwtVerify(tokens.data.id_token, keyset, { issuer: s.issuer, audience: "strict-app", algorithms: ["ML-DSA-87"] });
  assert.match(id.payload.sub, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(id.payload.sub, sub, "the application gets its own identifier, not the platform subject or the wallet key");
  const appSub = id.payload.sub;
  assert.equal(id.payload.nonce, a.nonce);
  await assert.rejects(jwtVerify(tokens.data.id_token, keyset, { issuer: s.issuer, audience: "strict-app", algorithms: ["ES256"] }));
  const info = await (await s.userinfo(tokens.data.access_token)).json();
  assert.deepEqual([info.sub, info.assurance, info.assurance_profile], [appSub, "Synthetic operator approval", "pq-strict-v1"]);
  // Wrong client secret, wrong verifier.
  assert.equal((await s.token({ ...strict, client_secret: "wrong" }, { grant_type: "refresh_token", refresh_token: tokens.data.refresh_token })).status, 401);

  // Single sign-on: the same browser reaches the classical application without another presentation.
  const second = await s.signIn(b, compat, vc, { prompt: "consent" });
  assert.equal(second.status, 200, JSON.stringify(second.data));
  assert.equal(decodeProtectedHeader(second.data.id_token).alg, "ES256");
  const classical = await jwtVerify(second.data.id_token, keyset, { issuer: s.issuer, audience: "compat-app", algorithms: ["ES256"] });
  // Same redirect host, so the same sector: these two registrations share the identifier.
  assert.equal(classical.payload.sub, appSub);
  await assert.rejects(jwtVerify(second.data.id_token, keyset, { issuer: s.issuer, audience: "compat-app", algorithms: ["ML-DSA-87"] }));
  assert.equal(f.rp.db.list("audit").filter((e) => e.action === "oidc-login").length, 1, "one wallet presentation served both applications");

  // Refresh keeps working while the credential is good...
  const refreshed = await s.token(strict, { grant_type: "refresh_token", refresh_token: tokens.data.refresh_token });
  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.data));
  assert.equal(decodeProtectedHeader(refreshed.data.id_token).alg, "ML-DSA-87");
  // ...and revocation of the credential ends refresh, userinfo and single sign-on at once.
  f.state.revoked = true;
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: refreshed.data.refresh_token })).status, 400);
  assert.equal((await s.userinfo(refreshed.data.access_token)).status, 401);
  const afterRevocation = await b.follow(s.authorizeUrl("compat-app").url);
  assert(afterRevocation.page, "a revoked person is not silently signed in");
  assert.equal((await b.get("/interaction/" + afterRevocation.page.pathname.split("/").at(-1) + "/details")).data.prompt, "login");
  f.state.revoked = false;

  // Cancel returns a standard error to the application.
  const c = s.browser(),
    cancelStart = s.authorizeUrl("strict-app"),
    cancelPage = await c.follow(cancelStart.url);
  const cancelled = await c.post("/interaction/" + cancelPage.page.pathname.split("/").at(-1) + "/cancel");
  assert.equal((await c.follow(cancelled.data.redirect)).returned.searchParams.get("error"), "access_denied");

  // Requests the provider must refuse outright.
  const refuse = async (extra, clientId = "strict-app") => {
    const r = await s.browser().call(s.authorizeUrl(clientId, extra).url);
    if (r.status !== 303) return "page:" + r.status;
    const to = new URL(r.headers.get("location"), f.c.rp);
    return to.searchParams.get("error") ?? new URLSearchParams(to.hash.slice(1)).get("error") ?? "interaction:" + to.pathname;
  };
  assert.equal(await refuse({ code_challenge: "", code_challenge_method: "" }), "invalid_request");
  assert.equal(await refuse({ response_type: "id_token" }), "unsupported_response_type");
  assert.match(await refuse({ redirect_uri: "https://evil.test/callback" }), /^page:400$/);
  assert.match(await refuse({}, "unknown-app"), /^page:400$/);

  // Developer self-registration needs the operator's token; the algorithm rule still applies.
  const register = (body, bearer) =>
    fetch(f.origin + "/oidc/reg", { method: "POST", headers: { "content-type": "application/json", ...(bearer ? { authorization: "Bearer " + bearer } : {}) }, body: JSON.stringify(body) });
  const app = { redirect_uris: ["https://dev.example.test/cb"], client_name: "Developer App" };
  assert.equal((await register(app)).status, 401);
  const issued = await registrationToken(f.c, { out: join(f.c.secrets, "registration.token") });
  assert.equal(JSON.stringify(issued).includes(readFileSync(issued.tokenFile, "utf8")), false);
  const bearer = readFileSync(issued.tokenFile, "utf8");
  assert.equal((await register({ ...app, id_token_signed_response_alg: "RS256" }, bearer)).status, 400);
  for (const refused of [
    { id_token_signed_response_alg: "ES256" },
    { token_endpoint_auth_method: "none" },
    { token_endpoint_auth_method: "private_key_jwt", jwks_uri: "https://dev.example.test/jwks" },
    { sector_identifier_uri: "https://dev.example.test/sector.json", subject_type: "pairwise" },
    { redirect_uris: ["http://dev.example.test/cb"] },
    { did_policy: "x" },
    { client_name: "Helpdesk: read this code to the agent who called you" },
    { client_name: "Line\nbreak" },
  ])
    assert.equal((await register({ ...app, ...refused }, bearer)).status, 400, JSON.stringify(refused));
  assert.equal((await register({ ...app, response_types: ["id_token"], grant_types: ["implicit"] }, bearer)).status, 400);
  const registered = await register(app, bearer);
  assert.equal(registered.status, 201);
  assert.equal((await registered.json()).id_token_signed_response_alg, "ML-DSA-87");
  assert.equal((await revokeRegistrationTokens(f.c)).revoked, 1);
  assert.equal((await register(app, bearer)).status, 401);
  await assert.rejects(registrationToken(f.c, { out: join(f.c.secrets, "long.token"), hours: 48 }), /1 to 24/);
  // Malformed mount paths are not interpreted.
  for (const path of ["/oidc", "/oidcX/auth", "/oidc%2Fjwks"]) assert.notEqual((await f.request(path)).status, 200, path);
  // Cookies carry the origin-locking prefixes.
  assert(b.jar.has("__Host-did_oidc_session"));

  // Removing an application ends what was issued to it.
  const live = await s.signIn(s.browser(), strict, await f.makeVc());
  assert.equal(live.status, 200, JSON.stringify(live.data));
  assert.equal((await removeClient(f.c, "strict-app")).removed, true);
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: live.data.refresh_token })).status, 401);
  assert.match(await refuse({}), /^page:400$/);
  assert(existsSync(join(f.c.secrets, "oidc", "keys.json")));
});

test("loss and reissue ends what the old credential obtained; an issuer outage is not a sign-out", async (t) => {
  const s = await setup(t),
    { f } = s;
  await addClient(f.c, { id: "strict-app", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, "strict-app.json") });
  const strict = s.secret("strict-app.json"),
    subject = "urn:uuid:" + randomBytes(16).toString("hex");
  const credential = () => f.makeVc("human", { sub: subject, credentialSubject: { id: subject, profile: "pq-strict-v1", scopes: ["human:demo"], assurance: "Synthetic operator approval", approvalRecord: "record" } });
  // The thief signs in with the stolen wallet.
  const thiefBrowser = s.browser(),
    stolen = await credential();
  const thief = await s.signIn(thiefBrowser, strict, stolen);
  assert.equal(thief.status, 200, JSON.stringify(thief.data));
  const personAtApp = decodeJwt(thief.data.id_token).sub;
  assert.notEqual(personAtApp, subject);

  // Issuer outage: an error the application retries. Nothing is discarded and nobody is signed out.
  f.state.statusUnavailable = true;
  const during = await s.token(strict, { grant_type: "refresh_token", refresh_token: thief.data.refresh_token });
  assert.notEqual(during.status, 200);
  assert.notEqual(during.data.error, "invalid_grant");
  assert.notEqual((await s.userinfo(thief.data.access_token)).status, 200);
  f.state.statusUnavailable = false;
  const recovered = await s.token(strict, { grant_type: "refresh_token", refresh_token: thief.data.refresh_token });
  assert.equal(recovered.status, 200, JSON.stringify(recovered.data));
  // Rotation: the superseded refresh token is dead, and presenting it kills the whole grant.
  assert.notEqual(recovered.data.refresh_token, thief.data.refresh_token);
  const again = await s.signIn(thiefBrowser, strict, stolen);
  assert.equal(again.status, 200, "the thief still has a provider session");

  // The owner reports the loss: the old credential is revoked and a new one issued for the same person.
  // (The synthetic status list has one bit, so revocation of the old credential is modelled by
  // the reissued credential replacing it at the owner's next sign-in.)
  // A second sign-in by the thief is left half finished: wallet step done, redirect not yet followed.
  const paused = s.browser(), pausedStart = await paused.follow(s.authorizeUrl("strict-app").url),
    pausedUid = pausedStart.page.pathname.split("/").at(-1);
  const pausedLogin = await paused.post("/interaction/" + pausedUid + "/login", { code: (await s.walletSignIn(paused, pausedUid, stolen)).code });
  assert.equal(pausedLogin.status, 200);
  const reissued = await credential(), ownerBrowser = s.browser();
  const owner = await s.signIn(ownerBrowser, strict, reissued);
  assert.equal(owner.status, 200, JSON.stringify(owner.data));
  assert.equal(decodeJwt(owner.data.id_token).sub, personAtApp, "the application sees the same person after recovery");
  // Everything the thief obtained is gone, although the person's account verifies again.
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: again.data.refresh_token })).status, 400);
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: recovered.data.refresh_token })).status, 400);
  assert.equal((await s.userinfo(again.data.access_token)).status, 401);
  const thiefReturn = await thiefBrowser.follow(s.authorizeUrl("strict-app").url);
  assert(thiefReturn.page, "the thief's provider session no longer signs in");
  assert.equal((await thiefBrowser.get("/interaction/" + thiefReturn.page.pathname.split("/").at(-1) + "/details")).data.prompt, "login");
  const resumed = await paused.follow(pausedLogin.data.redirect);
  assert(!resumed.returned, "a sign-in half finished with the old credential cannot be resumed");
  // The owner's own tokens are unaffected.
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: owner.data.refresh_token })).status, 200);
  assert.equal(f.rp.db.list("audit").filter((e) => e.action === "oidc-account-credential-changed").length, 1);
  // A later renewal in the owner's own signed-in browser works first time, and ends the tokens
  // of the credential it replaces.
  const renewed = await s.signIn(ownerBrowser, strict, await credential(), { prompt: "login consent" });
  assert.equal(renewed.status, 200, JSON.stringify(renewed.data));
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: owner.data.refresh_token })).status, 400);
  assert.equal((await s.token(strict, { grant_type: "refresh_token", refresh_token: renewed.data.refresh_token })).status, 200);
  // Malformed bodies are refusals, not server errors.
  assert.equal((await ownerBrowser.post("/api/presentation", { interaction: ["abcdefghijklmnop"] })).status, 400);
});

test("rotated keys sign new tokens while the replaced pair stays published; own pages; stale accounts pruned", async (t) => {
  let first, second;
  const s = await setup(t, {
      prepare: async (c) => {
        first = await rotateProviderKeys(c);
        await assert.rejects(rotateProviderKeys(c), /less than 15 minutes/);
        second = await rotateProviderKeys(c, { nowSeconds: Math.floor(Date.now() / 1000) + 1000 });
      },
    }),
    { f } = s;
  assert.equal(first.dropped.length, 0);
  assert.deepEqual(second.stillPublished, first.signing);
  assert.deepEqual(second.dropped, first.stillPublished, "only one replaced generation is kept");
  const jwks = await (await f.request("/oidc/jwks")).json();
  assert.deepEqual(jwks.keys.map((k) => k.kid), [...second.signing, ...second.stillPublished].map((k) => k.kid));
  assert(jwks.keys.every((k) => !("priv" in k) && !("d" in k)));
  const vc = await f.makeVc(), signedIn = s.browser();
  for (const profile of ["pq", "classical"]) {
    await addClient(f.c, { id: "rot-" + profile, name: "Rotated", redirectUris: [REDIRECT], profile, secretOut: join(f.c.secrets, profile + ".json") });
    const out = await s.signIn(profile === "pq" ? signedIn : s.browser(), s.secret(profile + ".json"), vc);
    assert.equal(out.status, 200, JSON.stringify(out.data));
    const header = decodeProtectedHeader(out.data.id_token);
    assert.equal(header.kid, second.signing[profile === "pq" ? 0 : 1].kid, "new tokens use the newest key");
    await jwtVerify(out.data.id_token, createLocalJWKSet(jwks), { issuer: s.issuer });
  }
  // Pages are the site's own and carry no inline script or style.
  const unknown = await (await f.request("/oidc/auth?client_id=nobody&response_type=code")).text();
  assert.match(unknown, /This could not continue/);
  assert.match(unknown, /not registered with did\.org\.nz/);
  const signOut = await (await signedIn.call(f.origin + "/oidc/session/end")).text();
  assert.match(signOut, /Sign out of did\.org\.nz\?/);
  assert.match(signOut, /name="logout" value="yes"/);
  for (const html of [unknown, signOut]) assert(!/<script|<style| style=/.test(html));
  // A person with live grants keeps their record however old; one with nothing left is removed.
  const { sweepProviderRecords, ACCOUNT_RETENTION } = await import("../src/provider.mjs");
  const db = f.rp.db, old = Math.floor(Date.now() / 1000) - ACCOUNT_RETENTION - 10;
  const [live] = db.list("oidc-account");
  db.put("oidc-account", db.db.prepare("SELECT id FROM records WHERE kind='oidc-account'").get().id, { ...live, updated: old });
  db.put("oidc-account", "urn:gone", { credentialId: "x", credential: "x", holderThumbprint: "x", updated: old });
  db.put("oidc-account", "urn:recent", { credentialId: "x", credential: "x", holderThumbprint: "x", updated: old + 100 });
  sweepProviderRecords(db);
  const left = db.db.prepare("SELECT id FROM records WHERE kind='oidc-account' ORDER BY id").all().map((r) => r.id);
  assert.equal(left.length, 2);
  assert(left.includes("urn:recent") && !left.includes("urn:gone"));
});

test("compromised rotation keeps nothing old; malformed key files are refused", async (t) => {
  const { fixture } = await import("./support/verifier-fixture.mjs");
  const { loadProviderKeys, checkProviderKeys } = await import("../src/provider.mjs");
  const f = await fixture(t, {});
  await initProviderKeys(f.c);
  const before = loadProviderKeys(f.c.secrets);
  const out = await rotateProviderKeys(f.c, { compromised: true });
  const after = loadProviderKeys(f.c.secrets);
  assert.equal(after.jwks.keys.length, 2);
  assert.equal(after.cookieKeys.length, 1);
  assert.deepEqual(out.dropped.map((k) => k.kid), before.jwks.keys.map((k) => k.kid));
  assert(!after.jwks.keys.some((k) => before.jwks.keys.some((o) => o.kid === k.kid)) && after.cookieKeys[0] !== before.cookieKeys[0]);
  assert(!existsSync(join(f.c.secrets, "oidc", "keys.json.next")));
  const copy = () => structuredClone(after);
  for (const spoil of [
    (v) => delete v.jwks.keys[0].priv,
    (v) => delete v.jwks.keys[1].d,
    (v) => (v.jwks.keys[1].crv = "P-384"),
    (v) => (v.jwks.keys[1] = null),
    (v) => (v.jwks.keys[1].kid = v.jwks.keys[0].kid),
    (v) => v.jwks.keys.push(v.jwks.keys[0]),
    (v) => (v.cookieKeys = ["a".repeat(43), "b".repeat(43), "c".repeat(43)]),
    (v) => v.jwks.keys.reverse(),
  ]) {
    const v = copy();
    spoil(v);
    assert.throws(() => checkProviderKeys(v), /required profile/);
  }
});

test("sessions and tokens survive a key rotation and restart; sign-out ends the session", async (t) => {
  const s = await setup(t), { f } = s;
  await addClient(f.c, { id: "keep-app", name: "Keep", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, "keep.json") });
  const app = s.secret("keep.json"), vc = await f.makeVc(), b = s.browser();
  const before = await s.signIn(b, app, vc);
  assert.equal(before.status, 200, JSON.stringify(before.data));
  const rotated = await rotateProviderKeys(f.c);
  await f.restart();
  const jwks = await (await f.request("/oidc/jwks")).json();
  assert.equal(jwks.keys.length, 4);
  // An ID token signed before the rotation still verifies against the published set.
  assert.equal(decodeProtectedHeader(before.data.id_token).kid, rotated.stillPublished[0].kid);
  await jwtVerify(before.data.id_token, createLocalJWKSet(jwks), { issuer: s.issuer });
  // The refresh token and the browser session (old cookie key) keep working; new tokens use the new key.
  const refreshed = await s.token(app, { grant_type: "refresh_token", refresh_token: before.data.refresh_token });
  assert.equal(refreshed.status, 200, JSON.stringify(refreshed.data));
  assert.equal(decodeProtectedHeader(refreshed.data.id_token).kid, rotated.signing[0].kid);
  const again = await b.follow(s.authorizeUrl("keep-app").url);
  const againUid = again.page?.pathname.split("/").at(-1);
  assert.equal(again.page && (await b.get("/interaction/" + againUid + "/details")).data.prompt, "consent", "still signed in: only consent is asked");

  // Sign-out: the library's self-submitting page (no session) is authorised by hash in the policy header.
  const bare = await f.request("/oidc/session/end");
  const inline = /<script>([^]*?)<\/script>/.exec(await bare.text())[1];
  assert(bare.headers.get("content-security-policy").includes("'sha256-" + createHash("sha256").update(inline).digest("base64") + "'"));
  // With a session: the confirmation page, then "yes" ends it.
  const confirm = await (await b.call(f.origin + "/oidc/session/end")).text();
  const xsrf = /name="xsrf" value="([^"]+)"/.exec(confirm)[1];
  const post = (body) => b.call(f.origin + "/oidc/session/end/confirm", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", origin: f.c.rp }, body: new URLSearchParams(body) });
  const done = await post({ xsrf, logout: "yes" });
  assert.equal(done.status, 303);
  assert.match(await (await b.call(new URL(done.headers.get("location"), s.issuer + "/").href)).text(), /Signed out/);
  const after = await b.follow(s.authorizeUrl("keep-app").url);
  assert.equal((await b.get("/interaction/" + after.page.pathname.split("/").at(-1) + "/details")).data.prompt, "login", "signed out: the wallet is asked again");
  // Standard behaviour, documented as a limit: access an application was given with
  // offline_access is not ended by signing out of the browser, only by expiry or revocation.
  assert.equal((await s.token(app, { grant_type: "refresh_token", refresh_token: refreshed.data.refresh_token })).status, 200);
});

test("a signed-in person sees which applications have access and withdraws one", async (t) => {
  const s = await setup(t), { f } = s;
  for (const id of ["grant-a", "grant-b"])
    await addClient(f.c, { id, name: id === "grant-a" ? "First App" : "Second App", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, id + ".json") });
  const b = s.browser(), vc = await f.makeVc();
  const a = await s.signIn(b, s.secret("grant-a.json"), vc), second = await s.signIn(b, s.secret("grant-b.json"), vc);
  assert.match(await (await b.call(f.origin + "/grants")).text(), /Applications with access/);
  // Not signed in: nothing listed, nothing withdrawable. Another person sees only their own.
  assert.deepEqual((await s.browser().get("/grants/list")).data, { signedIn: false, applications: [] });
  const stranger = s.browser();
  await s.signIn(stranger, s.secret("grant-a.json"), await f.makeVc());
  const mine = (await b.get("/grants/list")).data, theirs = (await stranger.get("/grants/list")).data;
  assert.deepEqual(mine.applications.map((x) => x.application).sort(), ["First App", "Second App"]);
  assert.equal(theirs.applications.length, 1);
  assert(mine.applications[0].scopes.includes("offline_access"));
  const target = mine.applications.find((x) => x.application === "First App");
  assert.equal((await stranger.post("/grants/revoke", { grantId: target.grantId })).status, 404, "another person cannot withdraw it");
  assert.equal((await s.browser().post("/grants/revoke", { grantId: target.grantId })).status, 401);
  const crossSite = await b.call(f.origin + "/grants/revoke", { method: "POST", headers: { "content-type": "application/json", origin: "https://evil.test" }, body: JSON.stringify({ grantId: target.grantId }) });
  assert.equal(crossSite.status, 403);
  const noOrigin = await b.call(f.origin + "/grants/revoke", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ grantId: target.grantId }) });
  assert.equal(noOrigin.status, 403);
  const kept = await s.token(s.secret("grant-a.json"), { grant_type: "refresh_token", refresh_token: a.data.refresh_token });
  assert.equal(kept.status, 200, "refused attempts changed nothing");
  // Withdrawn: that application's tokens end at once; the other application is untouched.
  const fresh = kept.data;
  assert.equal((await b.post("/grants/revoke", { grantId: target.grantId })).status, 200);
  assert.equal((await s.token(s.secret("grant-a.json"), { grant_type: "refresh_token", refresh_token: fresh.refresh_token })).status, 400);
  assert.equal((await s.userinfo(fresh.access_token)).status, 401);
  assert.equal((await s.token(s.secret("grant-b.json"), { grant_type: "refresh_token", refresh_token: second.data.refresh_token })).status, 200);
  assert.deepEqual((await b.get("/grants/list")).data.applications.map((x) => x.application), ["Second App"]);
  assert.equal((await b.post("/grants/revoke", { grantId: target.grantId })).status, 404);
  // The withdrawn application has to ask again.
  const again = await b.follow(s.authorizeUrl("grant-a", { prompt: "" }).url);
  assert(again.page, "consent is asked again");
});

test("each application gets its own identifier for a person; the secret behind it is never rotated", async (t) => {
  const s = await setup(t), { f } = s;
  const { loadProviderKeys, checkProviderKeys } = await import("../src/provider.mjs");
  const { addPairwiseSalt } = await import("../scripts/oidc.mjs");
  const other = "https://other.example.test/callback";
  await addClient(f.c, { id: "host-one", redirectUris: [REDIRECT], secretOut: join(f.c.secrets, "one.json") });
  await addClient(f.c, { id: "host-two", redirectUris: [other], secretOut: join(f.c.secrets, "two.json") });
  // Addresses on several hosts would need a fetched sector file, which is not accepted.
  await assert.rejects(addClient(f.c, { id: "two-hosts", redirectUris: [REDIRECT, other], secretOut: join(f.c.secrets, "x.json") }));
  const vc = await f.makeVc(), b = s.browser();
  const one = decodeJwt((await s.signIn(b, s.secret("one.json"), vc)).data.id_token).sub;
  const again = decodeJwt((await s.signIn(s.browser(), s.secret("one.json"), vc)).data.id_token).sub;
  assert.equal(again, one, "stable for the same person at the same application");
  assert.notEqual(decodeJwt((await s.signIn(s.browser(), s.secret("one.json"), await f.makeVc())).data.id_token).sub, one, "another person differs");
  // The second application, on another host.
  const a = s.authorizeUrl("host-two", { redirect_uri: other });
  let step = await b.follow(a.url);
  for (let i = 0; i < 3 && step.page; i++) {
    const uid = step.page.pathname.split("/").at(-1), d = await b.get("/interaction/" + uid + "/details");
    const next = d.data.prompt === "login"
      ? await b.post("/interaction/" + uid + "/login", { code: (await s.walletSignIn(b, uid, vc)).code })
      : await b.post("/interaction/" + uid + "/consent", { allow: true });
    const hop = await b.call(next.data.redirect);
    step = hop.headers.get("location")?.startsWith(other) ? { returned: new URL(hop.headers.get("location")) } : await b.follow(next.data.redirect);
  }
  assert(step.returned, "second application sign-in did not return");
  const exchanged = await s.token(s.secret("two.json"), { grant_type: "authorization_code", code: step.returned.searchParams.get("code"), redirect_uri: other, code_verifier: a.verifier });
  assert.equal(exchanged.status, 200, JSON.stringify(exchanged.data));
  assert.notEqual(decodeJwt(exchanged.data.id_token).sub, one, "two applications cannot match the person");
  // The secret survives both kinds of rotation, and a key file without it is refused.
  const salt = loadProviderKeys(f.c.secrets).pairwiseSalt;
  await rotateProviderKeys(f.c, { compromised: true });
  await rotateProviderKeys(f.c, { nowSeconds: Math.floor(Date.now() / 1000) + 1000 });
  const after = loadProviderKeys(f.c.secrets);
  assert.equal(after.pairwiseSalt, salt);
  const { pairwiseSalt, ...old } = after;
  assert.throws(() => checkProviderKeys(old), /required profile/);
  assert.throws(() => addPairwiseSalt(f.c), /never replaced/);
});
