#!/usr/bin/env node
// Operator tool for the OpenID Connect provider on the relying party. docs/OIDC-PROVIDER.md.
// Secrets are written to files the operator names and are never printed.
import { existsSync, mkdirSync, readFileSync, writeFileSync, renameSync, rmSync, openSync, writeSync, fsyncSync, closeSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { generateKeyPair, exportJWK, calculateJwkThumbprint } from "jose";
import { config } from "../src/config.mjs";
import { Store } from "../src/store.mjs";
import {
  OIDC_MOUNT,
  OIDC_KEY_FILE,
  OIDC_PQ_ALG,
  OIDC_CLASSICAL_ALG,
  createProvider,
  loadProviderKeys,
  checkProviderKeys,
} from "../src/provider.mjs";

const secretFile = (path, text) => {
  const target = resolve(path);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, text, { mode: 0o600, flag: "wx" });
  return target;
};

/** Creates the two token-signing keys and the cookie key. Refuses to overwrite. */
export async function initProviderKeys(c) {
  const path = join(c.secrets, OIDC_KEY_FILE);
  if (existsSync(path)) throw new Error("OpenID provider keys already exist; not overwriting");
  const keys = [];
  for (const alg of [OIDC_PQ_ALG, OIDC_CLASSICAL_ALG]) {
    const pair = await generateKeyPair(alg, { extractable: true });
    const jwk = { ...(await exportJWK(pair.privateKey)), alg, use: "sig" };
    keys.push({ ...jwk, kid: await calculateJwkThumbprint(await exportJWK(pair.publicKey)) });
  }
  secretFile(
    path,
    JSON.stringify({
      jwks: { keys },
      cookieKeys: [randomBytes(32).toString("base64url")],
      pairwiseSalt: randomBytes(32).toString("base64url"),
    }),
  );
  return { created: true, keyIds: keys.map((k) => ({ alg: k.alg, kid: k.kid })) };
}

/**
 * Replaces both signing keys and the cookie key. Takes effect when the relying party is restarted.
 * Normal: the pair being replaced stays published (and the old cookie key accepted) until the
 * NEXT rotation, so nobody is signed out; refused within 15 minutes of the previous rotation
 * because the running service may not have been restarted onto it yet.
 * compromised: nothing old is kept. Everyone is signed out and earlier tokens stop verifying.
 */
export async function rotateProviderKeys(c, { compromised = false, nowSeconds = Math.floor(Date.now() / 1000) } = {}) {
  const path = join(c.secrets, OIDC_KEY_FILE),
    current = loadProviderKeys(c.secrets),
    fresh = [];
  if (!compromised && typeof current.rotatedAt === "number" && nowSeconds - current.rotatedAt < 900)
    throw new Error("Keys were rotated less than 15 minutes ago; restart the relying party and wait, or use --compromised yes");
  for (const alg of [OIDC_PQ_ALG, OIDC_CLASSICAL_ALG]) {
    const pair = await generateKeyPair(alg, { extractable: true });
    const jwk = { ...(await exportJWK(pair.privateKey)), alg, use: "sig" };
    fresh.push({ ...jwk, kid: await calculateJwkThumbprint(await exportJWK(pair.publicKey)) });
  }
  const kept = compromised ? [] : current.jwks.keys.slice(0, 2);
  const next = checkProviderKeys({
    jwks: { keys: [...fresh, ...kept] },
    cookieKeys: [randomBytes(32).toString("base64url"), ...(compromised ? [] : [current.cookieKeys[0]])],
    rotatedAt: nowSeconds,
    // Never rotated, not even after a key theft: it is not a signing key, and changing it would
    // change every person's identifier at every application.
    pairwiseSalt: current.pairwiseSalt,
  });
  // Staged, flushed and only then renamed over the good file.
  const staged = path + ".next";
  rmSync(staged, { force: true });
  const fd = openSync(staged, "wx", 0o600);
  try {
    writeSync(fd, JSON.stringify(next));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(staged, path);
  const ids = (keys) => keys.map((k) => ({ alg: k.alg, kid: k.kid }));
  return {
    rotated: true,
    compromised,
    restartRequired: true,
    signing: ids(fresh),
    stillPublished: ids(kept),
    dropped: ids(current.jwks.keys.slice(kept.length)),
  };
}

/** One-time upgrade of a key file created before per-application identifiers existed. */
export function addPairwiseSalt(c) {
  const path = join(c.secrets, OIDC_KEY_FILE);
  if (!existsSync(path)) throw new Error("OpenID provider keys are not provisioned (init)");
  const value = JSON.parse(readFileSync(path, "utf8"));
  if (value.pairwiseSalt !== undefined) throw new Error("A pairwise salt already exists; it is never replaced");
  const next = checkProviderKeys({ ...value, pairwiseSalt: randomBytes(32).toString("base64url") });
  const staged = path + ".next";
  rmSync(staged, { force: true });
  const fd = openSync(staged, "wx", 0o600);
  try {
    writeSync(fd, JSON.stringify(next));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(staged, path);
  return { added: true, restartRequired: true };
}

const open = (c) => {
  const db = new Store(join(c.verifierData || c.data, "verifier.sqlite"));
  const provider = createProvider({
    issuer: c.rp + OIDC_MOUNT,
    db,
    keys: loadProviderKeys(c.secrets),
    account: async () => undefined,
  });
  return { db, provider };
};
const using = async (c, action) => {
  const { db, provider } = open(c);
  try {
    return await action(provider, db);
  } finally {
    db.close();
  }
};
const ID = /^[a-z0-9][a-z0-9-]{2,62}$/;

/** Registers a confidential application. The client secret goes only to secretOut. */
export const addClient = (c, { id, name, redirectUris, profile = "pq", secretOut, postLogoutRedirectUris = [], credential = "person" }) =>
  using(c, async (provider, db) => {
    if (!ID.test(id || "")) throw new Error("Client id must be 3-63 lowercase letters, digits or hyphens");
    if (!["pq", "classical"].includes(profile)) throw new Error("Profile must be pq or classical");
    if (!["person", "visitor"].includes(credential)) throw new Error("Credential must be person or visitor");
    if (!Array.isArray(redirectUris) || !redirectUris.length) throw new Error("At least one redirect URI is required");
    if (!secretOut) throw new Error("--secret-out is required; the secret is never printed");
    if (await provider.Client.find(id)) throw new Error("Client already exists");
    const metadata = {
      client_id: id,
      client_name: String(name || id).slice(0, 40),
      client_secret: randomBytes(48).toString("base64url"),
      redirect_uris: redirectUris,
      post_logout_redirect_uris: postLogoutRedirectUris,
      id_token_signed_response_alg: profile === "pq" ? OIDC_PQ_ALG : OIDC_CLASSICAL_ALG,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "client_secret_basic",
      // Signs people in with a demonstration visitor token instead of an approved-person credential.
      ...(credential === "visitor" ? { did_policy: "visitor" } : {}),
    };
    // The library validates the metadata exactly as it would for a registration request.
    await provider.Client.validate(metadata);
    // Secret file first: if it cannot be written the application is never registered.
    const written = secretFile(secretOut, JSON.stringify({ client_id: id, client_secret: metadata.client_secret, issuer: c.rp + OIDC_MOUNT }));
    await provider.Client.adapter.upsert(id, metadata);
    db.audit("oidc-client-added", id);
    return { added: true, clientId: id, tokenAlgorithm: metadata.id_token_signed_response_alg, credential, redirectUris, secretFile: written };
  });

export const listClients = (c) =>
  using(c, async (provider, db) =>
    db.db
      .prepare("SELECT id,data FROM records WHERE kind='oidc:Client' ORDER BY id")
      .all()
      .map((row) => {
        const p = JSON.parse(row.data).payload;
        return { clientId: row.id, name: p.client_name, tokenAlgorithm: p.id_token_signed_response_alg, ...(p.did_policy === "visitor" ? { credential: "visitor" } : {}), redirectUris: p.redirect_uris };
      }),
  );

/** Removes the application and every session-independent artefact issued to it. */
export const removeClient = (c, id) =>
  using(c, async (provider, db) => {
    if (!(await provider.Client.find(id))) throw new Error("No such client");
    const removed = db.db
      .prepare("DELETE FROM records WHERE kind LIKE 'oidc:%' AND (id=? AND kind='oidc:Client' OR json_extract(data,'$.payload.clientId')=?)")
      .run(id, id).changes;
    db.audit("oidc-client-removed", id);
    return { removed: true, clientId: id, records: removed };
  });

/** Cancels every outstanding registration token. */
export const revokeRegistrationTokens = (c) =>
  using(c, async (provider, db) => {
    const revoked = db.db.prepare("DELETE FROM records WHERE kind='oidc:InitialAccessToken'").run().changes;
    db.audit("oidc-registration-token", "revoked");
    return { revoked };
  });

/** One-day token that lets an application developer register one or more clients themselves. */
export const registrationToken = (c, { out, hours = 24 }) =>
  using(c, async (provider, db) => {
    if (!out) throw new Error("--out is required; the token is never printed");
    if (!Number.isInteger(hours) || hours < 1 || hours > 24) throw new Error("--hours must be 1 to 24");
    const token = await new provider.InitialAccessToken({ expiresIn: hours * 3600 }).save();
    db.audit("oidc-registration-token", "issued");
    return { issued: true, expiresInHours: hours, tokenFile: secretFile(out, token) };
  });

async function main(argv) {
  const [command, ...rest] = argv,
    flags = {};
  for (let i = 0; i < rest.length; i += 2) {
    if (!/^--[a-z-]+$/.test(rest[i]) || rest[i + 1] === undefined) throw new Error("Arguments are --name value pairs");
    (flags[rest[i].slice(2)] ||= []).push(rest[i + 1]);
  }
  const one = (name) => flags[name]?.at(-1);
  const c = config();
  if (command === "init") return initProviderKeys(c);
  if (command === "add-pairwise-salt") return addPairwiseSalt(c);
  if (command === "rotate-keys") return rotateProviderKeys(c, { compromised: one("compromised") === "yes" });
  if (command === "client-add")
    return addClient(c, { id: one("id"), name: one("name"), redirectUris: flags.redirect || [], postLogoutRedirectUris: flags["post-logout-redirect"] || [], profile: one("profile") || "pq", credential: one("credential") || "person", secretOut: one("secret-out") });
  if (command === "client-list") return listClients(c);
  if (command === "client-remove") return removeClient(c, one("id"));
  if (command === "registration-token-revoke") return revokeRegistrationTokens(c);
  if (command === "registration-token") return registrationToken(c, { out: one("out"), hours: Number(one("hours") || 24) });
  throw new Error("Commands: init | add-pairwise-salt | rotate-keys [--compromised yes] | client-add --id --name --redirect <uri> [--redirect …] [--profile pq|classical] [--credential person|visitor] --secret-out <file> | client-list | client-remove --id | registration-token --out <file> [--hours n] | registration-token-revoke");
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2)).then(
    (result) => console.log(JSON.stringify(result, null, 2)),
    (error) => {
      console.error(JSON.stringify({ ok: false, error: error.message }));
      process.exitCode = 1;
    },
  );
