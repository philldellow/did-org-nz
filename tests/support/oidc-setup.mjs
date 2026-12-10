// Shared scaffold for provider tests: the real relying party with the provider enabled, a
// cookie-keeping browser, a simulated phone, and whole sign-in helpers. Synthetic keys only.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes, createHash } from "node:crypto";
import { decodeJwt } from "jose";
import { fixture } from "./verifier-fixture.mjs";
import { initProviderKeys } from "../../scripts/oidc.mjs";

export const b64 = (b) => Buffer.from(b).toString("base64url");
export const REDIRECT = "https://app.example.test/callback";

export async function setup(t, { prepare } = {}) {
  const f = await fixture(t, {
    configure: async (c) => {
      c.oidc = true;
      await initProviderKeys(c);
      if (prepare) await prepare(c);
    },
  });
  await f.rp.oidcReady;
  const issuer = f.c.rp + "/oidc",
    local = (url) => url.replace(f.c.rp, f.origin);
  const secret = (name) => JSON.parse(readFileSync(join(f.c.secrets, name), "utf8"));
  // A browser: follows redirects by hand, maps the public origin to loopback, keeps cookies.
  const browser = () => {
    const jar = new Map();
    const call = async (url, options = {}) => {
      const r = await fetch(local(url), {
        redirect: "manual",
        ...options,
        headers: { ...(options.headers || {}), cookie: [...jar].map(([k, v]) => k + "=" + v).join("; ") },
      });
      for (const c of r.headers.getSetCookie()) {
        const pair = c.split(";")[0],
          i = pair.indexOf("=");
        if (pair.slice(i + 1) === "" || /expires=Thu, 01 Jan 1970/i.test(c)) jar.delete(pair.slice(0, i));
        else jar.set(pair.slice(0, i), pair.slice(i + 1));
      }
      return r;
    };
    /** Follows redirects until a page (returns its URL) or the application's redirect URI. */
    const follow = async (url) => {
      for (let hop = 0; hop < 10; hop++) {
        const r = await call(url);
        if (r.status < 300 || r.status >= 400) return { page: new URL(url), status: r.status, response: r };
        url = new URL(r.headers.get("location"), url).href;
        if (url.startsWith(REDIRECT)) return { returned: new URL(url) };
      }
      throw new Error("redirect loop");
    };
    const post = async (path, body = {}) => {
      const r = await call(f.origin + path, {
        method: "POST",
        headers: { "content-type": "application/json", origin: f.c.rp },
        body: JSON.stringify(body),
      });
      return { status: r.status, data: await r.json() };
    };
    const get = async (path) => {
      const r = await call(f.origin + path);
      return { status: r.status, data: await r.json() };
    };
    return { call, follow, post, get, jar };
  };
  const authorizeUrl = (clientId, extra = {}) => {
    const verifier = b64(randomBytes(32)),
      state = b64(randomBytes(16)),
      nonce = b64(randomBytes(16));
    const q = new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: REDIRECT,
      scope: "openid profile offline_access",
      prompt: "consent",
      state,
      nonce,
      code_challenge: b64(createHash("sha256").update(verifier).digest()),
      code_challenge_method: "S256",
      ...extra,
    });
    return { url: issuer + "/auth?" + q, verifier, state, nonce };
  };
  /** The phone: answers the QR for this interaction with a holder-signed presentation. */
  const walletSignIn = async (b, uid, vc, body = { interaction: uid }) => {
    const started = await b.post("/api/presentation", body);
    assert.equal(started.status, 201, JSON.stringify(started.data));
    const jar = await f.request("/request/" + started.data.id);
    const tx = { ...started.data, nonce: decodeJwt(await jar.text()).nonce };
    const sent = await f.submit(await f.presentation(tx, vc));
    assert.equal(sent.status, 200);
    return (await sent.json()).confirmation;
  };
  const token = async (client, body) => {
    const r = await fetch(f.origin + "/oidc/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: "Basic " + Buffer.from(client.client_id + ":" + client.client_secret).toString("base64"),
      },
      body: new URLSearchParams(body),
    });
    return { status: r.status, data: await r.json() };
  };
  const userinfo = (access) => fetch(f.origin + "/oidc/me", { headers: { authorization: "Bearer " + access } });
  /** Whole sign-in for one application; returns the code exchange result. */
  const signIn = async (b, client, vc, extra = {}) => {
    const a = authorizeUrl(client.client_id, extra);
    let step = await b.follow(a.url);
    for (let i = 0; i < 3 && step.page; i++) {
      const uid = step.page.pathname.split("/").at(-1),
        d = await b.get("/interaction/" + uid + "/details");
      assert.equal(d.status, 200, JSON.stringify(d.data));
      let next;
      if (d.data.prompt === "login") {
        const shown = await walletSignIn(b, uid, vc);
        next = await b.post("/interaction/" + uid + "/login", { code: shown.code });
      } else next = await b.post("/interaction/" + uid + "/consent", { allow: true });
      assert.equal(next.status, 200, JSON.stringify(next.data));
      step = await b.follow(next.data.redirect);
    }
    assert(step.returned, "sign-in did not return to the application");
    assert.equal(step.returned.searchParams.get("state"), a.state);
    const code = step.returned.searchParams.get("code");
    assert(code, step.returned.searchParams.get("error_description"));
    const exchanged = await token(client, { grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: a.verifier });
    return { ...exchanged, nonce: a.nonce };
  };
  return { f, issuer, local, secret, browser, authorizeUrl, walletSignIn, token, userinfo, signIn };
}
