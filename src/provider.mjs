// OpenID Connect provider in front of the relying party. See docs/OIDC-PROVIDER.md.
// Protocol, tokens, sessions and client registration are the maintained oidc-provider library;
// this file only supplies storage, keys, policy and the wallet-backed account lookup.
// It holds token-signing keys of its own and never any issuer or operator key.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import Provider, { errors } from "oidc-provider";
import { now, PROFILE } from "./crypto.mjs";

export const OIDC_MOUNT = "/oidc";
export const OIDC_PQ_ALG = "ML-DSA-87";
export const OIDC_CLASSICAL_ALG = "ES256";
export const OIDC_KEY_FILE = join("oidc", "keys.json");
const KIND = "oidc:";

/**
 * Library storage contract on the relying party's own SQLite store. Records carry their own
 * expiry and are never returned once expired; lookups by uid, user code and grant use JSON fields.
 */
export function storeAdapter(db) {
  const sql = db.db;
  // Session-bound token use looks records up by uid, and revocation by grant.
  sql.exec(
    "CREATE INDEX IF NOT EXISTS oidc_uid ON records(kind, json_extract(data,'$.payload.uid')) WHERE kind LIKE 'oidc:%';" +
      "CREATE INDEX IF NOT EXISTS oidc_grant ON records(kind, json_extract(data,'$.payload.grantId')) WHERE kind LIKE 'oidc:%';" +
      "CREATE INDEX IF NOT EXISTS oidc_account ON records(json_extract(data,'$.payload.accountId')) WHERE kind LIKE 'oidc:%';",
  );
  return class StoreAdapter {
    constructor(name) {
      this.kind = KIND + name;
    }
    async upsert(id, payload, expiresIn) {
      db.put(this.kind, id, {
        payload,
        // Zero is a real (already elapsed) lifetime, not "no expiry".
        ...(expiresIn !== undefined ? { exp: now() + expiresIn } : {}),
      });
    }
    live(row) {
      if (!row) return undefined;
      const value = JSON.parse(row.data);
      if (value.exp !== undefined && value.exp <= now()) return undefined;
      return value.payload;
    }
    async find(id) {
      return this.live(
        sql.prepare("SELECT data FROM records WHERE kind=? AND id=?").get(this.kind, id),
      );
    }
    async by(field, value) {
      return this.live(
        sql
          .prepare(
            "SELECT data FROM records WHERE kind=? AND json_extract(data,?)=? LIMIT 1",
          )
          .get(this.kind, "$.payload." + field, value),
      );
    }
    findByUid(uid) {
      return this.by("uid", uid);
    }
    findByUserCode(userCode) {
      return this.by("userCode", userCode);
    }
    async consume(id) {
      db.atomic(() => {
        const value = db.get(this.kind, id);
        if (value) {
          value.payload.consumed = now();
          db.put(this.kind, id, value);
        }
      });
    }
    async destroy(id) {
      db.delete(this.kind, id);
    }
    async revokeByGrantId(grantId) {
      sql
        .prepare(
          "DELETE FROM records WHERE kind=? AND json_extract(data,'$.payload.grantId')=?",
        )
        .run(this.kind, grantId);
    }
  };
}

/**
 * Ends everything the provider holds for one person: sessions, grants and every token.
 * Used when the credential behind the account changes (loss and reissue), so nothing obtained
 * with the previous credential survives the owner's next sign-in.
 */
export function endAccountAuthority(db, sub, { keepInteraction = "", keepSession = "" } = {}) {
  // Sign-ins still in flight carry the person in other fields; a half-finished one made with the
  // previous credential must not be resumable afterwards. The sign-in doing the replacing, and
  // the browser session it started from, are the owner's own and are kept.
  return db.db
    .prepare(
      "DELETE FROM records WHERE kind LIKE 'oidc:%' AND kind<>'oidc:Client' AND (" +
        "(json_extract(data,'$.payload.accountId')=?1 AND NOT (kind='oidc:Session' AND json_extract(data,'$.payload.uid')=?3)) OR " +
        "(kind='oidc:Interaction' AND id<>?2 AND (json_extract(data,'$.payload.result.login.accountId')=?1 OR json_extract(data,'$.payload.session.accountId')=?1)))",
    )
    .run(sub, keepInteraction, keepSession).changes;
}

/** The applications one person has allowed, newest first. Expired grants are not listed. */
export function listGrants(db, sub) {
  return db.db
    .prepare(
      "SELECT id, data FROM records WHERE kind='oidc:Grant' AND json_extract(data,'$.payload.accountId')=?",
    )
    .all(sub)
    .map((row) => ({ id: row.id, ...JSON.parse(row.data) }))
    .filter((g) => g.exp === undefined || g.exp > now())
    .map((g) => ({
      grantId: g.id,
      clientId: g.payload.clientId,
      scopes: String(g.payload.openid?.scope || "").split(" ").filter(Boolean),
      granted: g.payload.iat,
      expires: g.exp,
    }))
    .sort((a, b) => (b.granted || 0) - (a.granted || 0));
}

/**
 * Withdraws one application's access: the grant and every code and token issued under it.
 * Only a grant belonging to this person can be withdrawn. Returns whether anything was removed.
 */
export function revokeGrant(db, sub, grantId) {
  if (typeof grantId !== "string" || !grantId) return false;
  return db.atomic(() => {
    const owned = db.db
      .prepare(
        "SELECT 1 FROM records WHERE kind='oidc:Grant' AND id=? AND json_extract(data,'$.payload.accountId')=?",
      )
      .get(grantId, sub);
    if (!owned) return false;
    db.db
      .prepare(
        "DELETE FROM records WHERE kind LIKE 'oidc:%' AND kind<>'oidc:Client' AND (json_extract(data,'$.payload.grantId')=?1 OR (kind='oidc:Grant' AND id=?1))",
      )
      .run(grantId);
    return true;
  });
}

/**
 * Removes expired provider records, then the stored credential of anyone who has no session,
 * grant or token left and has not signed in for longer than any grant can live. Clients have
 * no expiry and are never touched.
 */
export const ACCOUNT_RETENTION = 15 * 86400;
export function sweepProviderRecords(db) {
  const expired = db.db
    .prepare(
      "DELETE FROM records WHERE kind LIKE 'oidc:%' AND json_extract(data,'$.exp') IS NOT NULL AND json_extract(data,'$.exp') < ?",
    )
    .run(now() - 60).changes;
  const accounts = db.db
    .prepare(
      "DELETE FROM records WHERE kind='oidc-account' AND json_extract(data,'$.updated') < ? AND id NOT IN " +
        "(SELECT json_extract(data,'$.payload.accountId') FROM records WHERE kind LIKE 'oidc:%' AND json_extract(data,'$.payload.accountId') IS NOT NULL)",
    )
    .run(now() - ACCOUNT_RETENTION).changes;
  return expired + accounts;
}

const escape = (value) =>
  String(value ?? "").replace(/[&<>"']/g, (ch) => "&#" + ch.charCodeAt(0) + ";");
/** Provider pages in the site's own style. No inline script or style: the service's CSP forbids both. */
const page = (title, body) =>
  '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  '<meta name="theme-color" content="#071522"><title>' + escape(title) + ' · did.org.nz</title><link rel="stylesheet" href="/style.css"></head>' +
  '<body class="signin-app"><header><div class="top"><span class="brand"><span class="wordmark">id</span>did<span>.org.nz</span></span></div></header>' +
  '<main class="account-main"><h1>' + escape(title) + "</h1>" + body + "</main><footer>did.org.nz</footer></body></html>";
const ERROR_TEXT = {
  invalid_client: "The application that sent you here is not registered with did.org.nz.",
  invalid_redirect_uri: "The application that sent you here asked to return to an address it has not registered.",
  invalid_request: "The application sent a sign-in request that did.org.nz cannot accept.",
  access_denied: "The sign-in was not completed.",
};

/**
 * One ML-DSA-87 and one ES256 signing key, optionally followed by the pair they replaced
 * (published so tokens signed just before a rotation still verify), plus cookie keys.
 * Fails closed otherwise.
 */
export function loadProviderKeys(secrets) {
  const path = join(secrets, OIDC_KEY_FILE);
  if (!existsSync(path))
    throw new Error("OpenID provider keys are not provisioned (scripts/oidc.mjs init)");
  return checkProviderKeys(JSON.parse(readFileSync(path, "utf8")));
}
export function checkProviderKeys(value) {
  const keys = value?.jwks?.keys;
  if (
    !Array.isArray(keys) ||
    keys.some((k) => !k || typeof k !== "object") ||
    ![2, 4].includes(keys.length) ||
    keys.some(
      (k, i) =>
        k.kty !== (i % 2 ? "EC" : "AKP") ||
        k.alg !== (i % 2 ? OIDC_CLASSICAL_ALG : OIDC_PQ_ALG) ||
        k.use !== "sig" ||
        typeof k.kid !== "string" ||
        // Private members present, and the one curve this profile signs with.
        (i % 2 ? k.crv !== "P-256" || typeof k.d !== "string" : typeof k.priv !== "string"),
    ) ||
    new Set(keys.map((k) => k.kid)).size !== keys.length ||
    // Secret from which each application's own identifier for a person is derived. It is never
    // rotated: changing or losing it changes who every application thinks each person is.
    typeof value.pairwiseSalt !== "string" ||
    !/^[A-Za-z0-9_-]{43,}$/.test(value.pairwiseSalt) ||
    !Array.isArray(value.cookieKeys) ||
    !value.cookieKeys.length ||
    value.cookieKeys.length > 2 ||
    value.cookieKeys.some((k) => typeof k !== "string" || k.length < 43)
  )
    throw new Error("OpenID provider key file does not match the required profile");
  return value;
}

/**
 * account(sub) must return the CURRENT verified account or undefined. It is called for every
 * token, refresh and userinfo response, so a revoked or expired credential ends access there
 * and not merely at the next interactive sign-in.
 */
export function createProvider({ issuer, db, keys, account }) {
  const secure = new URL(issuer).protocol === "https:";
  const provider = new Provider(issuer, {
    adapter: storeAdapter(db),
    jwks: keys.jwks,
    cookies: {
      keys: keys.cookieKeys,
      // Prefixed so a sibling origin under the same registrable domain cannot plant them.
      names: secure
        ? { session: "__Host-did_oidc_session", interaction: "__Secure-did_oidc_interaction", resume: "__Secure-did_oidc_resume" }
        : { session: "did_oidc_session", interaction: "did_oidc_interaction", resume: "did_oidc_resume" },
      long: { httpOnly: true, sameSite: "lax", signed: true },
      short: { httpOnly: true, sameSite: "lax", signed: true },
    },
    // The algorithm is fixed per client. Nothing outside these two can be registered, and the
    // default is post-quantum: a classical client is a deliberate, visible compatibility choice.
    enabledJWA: {
      idTokenSigningAlgValues: [OIDC_PQ_ALG, OIDC_CLASSICAL_ALG],
      userinfoSigningAlgValues: [OIDC_PQ_ALG, OIDC_CLASSICAL_ALG],
      introspectionSigningAlgValues: [OIDC_PQ_ALG, OIDC_CLASSICAL_ALG],
      authorizationSigningAlgValues: [OIDC_PQ_ALG, OIDC_CLASSICAL_ALG],
    },
    // One client authentication method; no keys or documents fetched from client-chosen URLs.
    clientAuthMethods: ["client_secret_basic"],
    rotateRefreshToken: true,
    clientDefaults: {
      id_token_signed_response_alg: OIDC_PQ_ALG,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "client_secret_basic",
      subject_type: "pairwise",
    },
    // Runs for every client, operator-added or self-registered. The library permits plain http
    // redirect addresses for web applications using the code flow; this deployment does not.
    extraClientMetadata: {
      properties: ["did_policy"],
      validator: (ctx, key, value, metadata) => {
        // Only the operator (no request context) can mark an application as accepting visitor tokens.
        if (value !== undefined && (ctx || value !== "visitor"))
          throw new errors.InvalidClientMetadata("did_policy is not a registrable field");
        for (const field of ["jwks_uri", "jwks", "sector_identifier_uri"])
          if (metadata[field] !== undefined)
            throw new errors.InvalidClientMetadata(field + " is not accepted");
        // ctx is present only for a self-registration request. The classical profile is a
        // deliberate operator decision (scripts/oidc.mjs client-add --profile classical).
        if (ctx && metadata.id_token_signed_response_alg !== OIDC_PQ_ALG)
          throw new errors.InvalidClientMetadata(
            "self-registered applications use ML-DSA-87; the operator registers classical ones",
          );
        // The name is shown to people on their phone beside a sign-in code: a short label, never a sentence.
        if (metadata.client_name !== undefined && !/^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,39}$/u.test(metadata.client_name))
          throw new errors.InvalidClientMetadata(
            "client_name must be 1 to 40 letters, digits, spaces, dots, hyphens or underscores",
          );
        if (metadata.application_type !== "native")
          for (const uri of [
            ...(metadata.redirect_uris || []),
            ...(metadata.post_logout_redirect_uris || []),
          ])
            if (!String(uri).startsWith("https://"))
              throw new errors.InvalidClientMetadata(
                "redirect addresses of web applications must use https",
              );
      },
    },
    // Each application gets its own stable identifier for a person, so two applications cannot
    // match their users against each other. The sector is the host of the redirect addresses;
    // an application whose addresses span several hosts cannot register (no fetched sector file).
    subjectTypes: ["pairwise"],
    pairwiseIdentifier: async (ctx, accountId, client) =>
      createHmac("sha256", Buffer.from(keys.pairwiseSalt, "base64url"))
        .update(client.sectorIdentifier + "\n" + accountId)
        .digest("base64url"),
    responseTypes: ["code"],
    pkce: { required: () => true },
    scopes: ["openid", "offline_access", "profile"],
    // Profile claims go inside the signed ID token as well as userinfo, so an application decides
    // on values covered by the provider's signature and not only on a response it fetched over TLS.
    conformIdTokenClaims: false,
    claims: {
      openid: ["sub"],
      profile: ["name", "assurance", "assurance_profile", "credential_type"],
    },
    findAccount: async (ctx, sub) => {
      const current = await account(sub, ctx?.oidc?.client);
      if (!current) {
        // A browser session for someone whose credential no longer verifies is signed out here,
        // so the next step is a fresh wallet presentation and never a token.
        const session = ctx?.oidc?.session;
        if (session?.accountId === sub) {
          for (const field of ["accountId", "loginTs", "amr", "acr", "authorizations"])
            delete session[field];
          session.resetIdentifier();
        }
        return undefined;
      }
      return {
        accountId: sub,
        claims: async () => ({
          sub,
          ...(current.name ? { name: current.name } : {}),
          assurance: current.assurance,
          assurance_profile: PROFILE,
          credential_type: current.credentialType,
        }),
      };
    },
    features: {
      devInteractions: { enabled: false },
      registration: { enabled: true, initialAccessToken: true },
      revocation: { enabled: true },
      rpInitiatedLogout: {
        enabled: true,
        // The library's hidden form carries the request; these two buttons submit it.
        logoutSource: async (ctx, form) => {
          ctx.body = page(
            "Sign out of did.org.nz?",
            '<section class="card"><p>You have left the application. Do you also want to end your did.org.nz sign-in in this browser, so the next application asks for your wallet again?</p>' +
              form +
              '<div class="actions"><button autofocus type="submit" form="op.logoutForm" name="logout" value="yes">Yes, sign me out</button>' +
              '<button class="secondary" type="submit" form="op.logoutForm">No, stay signed in</button></div></section>',
          );
        },
        postLogoutSuccessSource: async (ctx) => {
          ctx.body = page(
            "Signed out",
            '<section class="card"><p>Your did.org.nz sign-in in this browser has ended. You can close this page.</p></section>',
          );
        },
      },
    },
    renderError: async (ctx, out) => {
      ctx.type = "html";
      ctx.body = page(
        "This could not continue",
        '<section class="card"><p>' +
          escape(Object.hasOwn(ERROR_TEXT, out.error) ? ERROR_TEXT[out.error] : "This request could not be completed.") +
          "</p><p>Return to the application and start again.</p>" +
          '<p class="notice">Reference: ' + escape(out.error) + "</p></section>",
      );
    },
    interactions: { url: (ctx, interaction) => "/interaction/" + interaction.uid },
    ttl: {
      Session: 8 * 3600,
      Interaction: 600,
      AuthorizationCode: 60,
      AccessToken: 600,
      IdToken: 600,
      RefreshToken: 14 * 86400,
      Grant: 14 * 86400,
      InitialAccessToken: 86400,
    },
  });
  // The public origin is configuration, never a request header (see mountProvider).
  provider.proxy = true;
  return provider;
}

/** Hands a request under /oidc to the library with the configured public origin forced. */
export function mountProvider(provider, publicOrigin) {
  const callback = provider.callback(),
    origin = new URL(publicOrigin);
  return (req, res) => {
    req.headers["x-forwarded-proto"] = origin.protocol.slice(0, -1);
    req.headers["x-forwarded-host"] = origin.host;
    delete req.headers["x-forwarded-for"];
    // Only the plain form "/oidc/..." is handed over; anything else is not ours to interpret.
    if (!req.url.startsWith(OIDC_MOUNT + "/")) {
      res.statusCode = 404;
      return res.end();
    }
    req.originalUrl = req.url;
    req.url = req.url.slice(OIDC_MOUNT.length);
    return callback(req, res);
  };
}

/** For interaction routes outside the mount: same forced origin, URL untouched. */
export function forcePublicOrigin(req, publicOrigin) {
  const origin = new URL(publicOrigin);
  req.headers["x-forwarded-proto"] = origin.protocol.slice(0, -1);
  req.headers["x-forwarded-host"] = origin.host;
  delete req.headers["x-forwarded-for"];
}
