/** Explicit classical interoperability issuer/RP. This profile never grants PQ resource access. */
import https from "node:https";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { createPrivateKey } from "node:crypto";
import { gunzipSync } from "node:zlib";
import {
  SignJWT,
  jwtVerify,
  importJWK,
  calculateJwkThumbprint,
  decodeJwt,
  decodeProtectedHeader,
} from "jose";
import { Store } from "./store.mjs";
import { config } from "./config.mjs";
import { hash, random, now, thumbprint, verify as verifyPq } from "./crypto.mjs";
import { reply, json, cookies, fail, pinnedFetch } from "./http.mjs";
import {
  createIssuerMetadata,
  createProtocol,
  nativeCallbacks,
  verifyIssuanceProof,
  createPresentationRequest,
  parsePresentationResponse,
} from "./protocol.mjs";

import { pinnedAuthority, bindingCheckpoint } from "./authority-host.mjs";
export const COMPAT_PROFILE = "wallet-interop-v1";
export const COMPAT_CONFIGURATION = "approved-human-compat";
export function compatibilityConfig(c = config()) {
  return {
    ...c,
    compatIssuer:
      process.env.COMPAT_ISSUER_URL || "https://host.docker.internal:8783",
    compatRp: process.env.COMPAT_RP_URL || "https://host.docker.internal:8784",
    compatBind: process.env.COMPAT_BIND || "0.0.0.0",
  };
}
const read = (p) => JSON.parse(readFileSync(p, "utf8"));
export function compatPublic(key) {
  if (
    key?.kty !== "EC" ||
    key.crv !== "P-256" ||
    (key.alg && key.alg !== "ES256") ||
    typeof key.x !== "string" ||
    typeof key.y !== "string" ||
    "d" in key
  )
    throw fail(400, "Only public ES256 P-256 keys are allowed");
  return { kty: "EC", crv: "P-256", alg: "ES256", x: key.x, y: key.y };
}
async function signCompat(payload, key, typ, kid) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: "ES256", typ, kid })
    .sign(await importJWK(key, "ES256"));
}
function listenTls(handler, c, origin) {
  const server = https.createServer(
    {
      key: readFileSync(join(c.secrets, "tls/key.pem")),
      cert: readFileSync(join(c.secrets, "tls/cert.pem")),
      minVersion: "TLSv1.3",
      enableTrace: process.env.COMPAT_TLS_TRACE === "1",
      ecdhCurve: "X25519MLKEM768:X25519",
    },
    async (req, res) => {
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Cache-Control", "no-store");
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'none'; frame-ancestors 'none'",
      );
      try {
        if (req.headers.host !== new URL(origin).host)
          throw fail(421, "Unconfigured host");
        await handler(req, res, new URL(req.url, origin));
      } catch (e) {
        reply(res, e.status || 400, {
          error: e.status
            ? e.message
            : "Compatibility request rejected: " + e.message,
        });
      }
    },
  );
  server.requestTimeout = 15000;
  server.headersTimeout = 10000;
  server.listen(Number(new URL(origin).port || 443), c.compatBind);
  return server;
}
function ensureApproval(e) {
  if (
    !e ||
    e.status !== "approved" ||
    e.profile !== COMPAT_PROFILE ||
    e.kind !== "human" ||
    e.approval?.profile !== COMPAT_PROFILE ||
    e.approval?.holderThumbprint !== e.holderThumbprint ||
    e.approval?.subject !== e.subject
  )
    throw fail(403, "Bound administrator compatibility approval required");
}
export function startCompatibilityIssuer(given = config()) {
  const c = compatibilityConfig(given),
    db = new Store(join(c.data, "issuer.sqlite")),
    key = read(join(c.secrets, "compatibility/key.json"));
  const publicKey = compatPublic(key.publicKey);
  const configuration = {
    format: "jwt_vc_json",
    credential_metadata: {
      display: [{ name: "Operator approved person (classical compatibility)", locale: "en-NZ" }],
    },
    credential_definition: { type: ["VerifiableCredential", "ApprovedPerson"] },
    credential_signing_alg_values_supported: ["ES256"],
    cryptographic_binding_methods_supported: ["jwk"],
    proof_types_supported: {
      jwt: { proof_signing_alg_values_supported: ["ES256"] },
    },
  };
  const meta = createIssuerMetadata(c.compatIssuer, {
    [COMPAT_CONFIGURATION]: configuration,
  });
  const protocolIssuer = createProtocol(nativeCallbacks()).issuer;
  const metadata = () => ({
    ...meta.credentialIssuer,
    authorization_servers: [c.compatIssuer],
  });
  const handler = async (req, res, u) => {
    if (req.method === "GET" && u.pathname === "/health")
      return reply(res, 200, {
        service: "compatibility-issuer",
        profile: COMPAT_PROFILE,
        alg: "ES256",
      });
    if (req.method === "GET" && u.pathname === "/public-key")
      return reply(res, 200, publicKey);
    if (
      req.method === "GET" &&
      u.pathname === "/.well-known/openid-credential-issuer"
    )
      return reply(res, 200, metadata());
    if (
      req.method === "GET" &&
      u.pathname === "/.well-known/oauth-authorization-server"
    )
      return reply(res, 200, {
        issuer: c.compatIssuer,
        token_endpoint: c.compatIssuer + "/token",
        grant_types_supported: [
          "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        ],
        token_endpoint_auth_methods_supported: ["none"],
      });
    if (req.method === "GET" && u.pathname.startsWith("/offers/")) {
      const offer = db.get("compat-offer", hash(u.pathname.split("/").at(-1)));
      if (!offer || offer.exp < now())
        throw fail(404, "Expired offer reference");
      return reply(res, 200, offer.offer);
    }
    if (req.method === "POST" && u.pathname === "/token") {
      const b = await json(req);
      if (
        b.grant_type !== "urn:ietf:params:oauth:grant-type:pre-authorized_code"
      )
        throw fail(400, "Unsupported grant");
      const codeHash = hash(b["pre-authorized_code"] || ""),
        record = db.get("code", codeHash);
      if (!record || record.exp < now())
        throw fail(403, "Invalid or used pre-authorized code");
      ensureApproval(db.get("enrollment", record.enrollmentId));
      const accessToken = random();
      db.atomic(() => {
        if (!db.delete("code", codeHash)) throw fail(409, "Code consumed");
        db.put("compat-issuance", hash(accessToken), {
          enrollmentId: record.enrollmentId,
          exp: now() + 120,
          used: false,
        });
      });
      return reply(res, 200, {
        access_token: accessToken,
        token_type: "Bearer",
        expires_in: 120,
      });
    }
    if (req.method === "POST" && u.pathname === "/nonce") {
      const nonce = random();
      db.put("compat-nonce", hash(nonce), { exp: now() + 120, used: false });
      return reply(res, 200, { c_nonce: nonce, c_nonce_expires_in: 120 });
    }
    if (req.method === "POST" && u.pathname === "/credential") {
      const token = (req.headers.authorization || "").replace(/^Bearer /, ""),
        grant = db.get("compat-issuance", hash(token));
      if (!grant || grant.used || grant.exp < now())
        throw fail(403, "Invalid compatibility issuance grant");
      const e = db.get("enrollment", grant.enrollmentId);
      ensureApproval(e);
      const b = await json(req);
      const parsedRequest = await protocolIssuer.parseCredentialRequest({
        credentialRequest: b,
        contentType: "application/json",
        issuerMetadata: meta,
      });
      if (b.credential_configuration_id !== COMPAT_CONFIGURATION)
        throw fail(400, "Wrong compatibility configuration");
      const proof = parsedRequest.proofs?.jwt?.[0];
      if (!proof) throw fail(403, "Holder proof required");
      const decoded = JSON.parse(Buffer.from(proof.split(".")[1], "base64url"));
      const nonce = db.get("compat-nonce", hash(decoded.nonce || ""));
      if (!nonce || nonce.used || nonce.exp < now())
        throw fail(403, "Missing, used or expired nonce");
      await verifyIssuanceProof({
        jwt: proof,
        issuer: c.compatIssuer,
        nonce: decoded.nonce,
        publicJwk: compatPublic(e.publicKey),
        nonceExpiresAt: new Date(nonce.exp * 1000),
      });
      const t = now(),
        id = "urn:uuid:" + crypto.randomUUID(),
        statusIndex = db.list("credential").length,
        exp = t + e.approval.validitySeconds;
      const holderDid =
        "did:jwk:" +
        Buffer.from(JSON.stringify(compatPublic(e.publicKey))).toString(
          "base64url",
        );
      const payload = {
        iss: c.compatIssuer,
        sub: holderDid,
        jti: id,
        iat: t,
        nbf: t,
        exp,
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        id,
        type: ["VerifiableCredential", "ApprovedPerson"],
        issuer: c.compatIssuer,
        validFrom: new Date(t * 1000).toISOString(),
        validUntil: new Date(exp * 1000).toISOString(),
        credentialSubject: {
          id: holderDid,
          subjectId: e.subject,
          ...e.claims,
          profile: COMPAT_PROFILE,
          scopes: ["compat:demo"],
          assurance: e.approval.assurance,
          approvalRecord: e.approval.nonce,
        },
        cnf: { jwk: compatPublic(e.publicKey) },
        credentialStatus: {
          id: c.issuer + "/status/1#" + statusIndex,
          type: "BitstringStatusListEntry",
          statusPurpose: "revocation",
          statusListIndex: String(statusIndex),
          statusListCredential: c.issuer + "/status/1",
        },
      };
      const credential = await signCompat(
        payload,
        key.privateKey,
        "vc+jwt",
        c.compatIssuer + "#compat-issuer-1",
      );
      db.atomic(() => {
        const current = db.get("enrollment", e.id);
        ensureApproval(current);
        if (
          current.approval.nonce !== e.approval.nonce ||
          db.get("compat-issuance", hash(token))?.used ||
          db.get("compat-nonce", hash(decoded.nonce))?.used ||
          db.list("credential").some((x) => x.enrollmentId === e.id)
        )
          throw fail(409, "Issuance already consumed or approval changed");
        if (db.list("credential").length !== statusIndex)
          throw fail(409, "Concurrent issuance; retry");
        db.put("compat-issuance", hash(token), { ...grant, used: true });
        db.put("compat-nonce", hash(decoded.nonce), { ...nonce, used: true });
        db.put("credential", id, {
          id,
          enrollmentId: e.id,
          accountId: e.accountId,
          subject: e.subject,
          holderThumbprint: e.holderThumbprint,
          statusIndex,
          exp,
          revoked: false,
          profile: COMPAT_PROFILE,
          kid: c.compatIssuer + "#compat-issuer-1",
        });
        db.audit("compatibility-credential-issued", id);
      });
      const response = await protocolIssuer.createCredentialResponse({
        credentialRequest: parsedRequest,
        credentials: [{ credential }],
      });
      return reply(res, 200, response.credentialResponse);
    }
    throw fail(404, "Not found");
  };
  return {
    db,
    handler,
    server: c.noListen ? null : listenTls(handler, c, c.compatIssuer),
  };
}

export function startCompatibilityVerifier(given = config()) {
  const c = compatibilityConfig(given),
    db = new Store(
      join(
        process.env.COMPAT_VERIFIER_DATA_DIR || c.data,
        "compatibility-verifier.sqlite",
      ),
    ),
    key = read(join(c.secrets, "compatibility-verifier/key.json")),
    trustedIssuer = compatPublic(
      read(join(c.data, "compatibility-public.json")),
    );
  const deployment = read(join(c.data, "deployment.json"));
  // Same owner-anchor continuity as the strict relying party: pinned in this verifier's own
  // database, replaced only through the pinned recovery key. The trust checkpoint records which
  // anchor it was seen under: versions shown by a retired anchor do not bind its successor (the
  // succession's own floor does), and a request in flight across a succession cannot write one.
  const authority = pinnedAuthority({ data: c.data, db, deploymentId: deployment.id });
  const followAuthority = () =>
    authority().catch((error) => console.error("compatibility verifier: owner anchor continuity: " + error.message));
  followAuthority();
  setInterval(followAuthority, 60000).unref();

  const trustUrl = c.issuerInternal + "/trust.jws",
    statusUrl = c.issuerInternal + "/status/1";
  const currentStatus = async (status) => {
    if (
      status?.type !== "BitstringStatusListEntry" ||
      status.statusPurpose !== "revocation" ||
      status.statusListCredential !== c.issuer + "/status/1" ||
      !/^(0|[1-9][0-9]{0,5})$/.test(status.statusListIndex) ||
      status.id !== c.issuer + "/status/1#" + status.statusListIndex
    )
      throw fail(403, "Untrusted status reference");
    const pinned = await authority(),
      trustToken = await pinnedFetch(trustUrl, [trustUrl]),
      bundle = await verifyPq(trustToken, pinned.anchor, {
        typ: "trust-bundle+jwt",
        issuer: deployment.id,
      });
    if (
      bundle.issuer !== c.issuer ||
      !Number.isSafeInteger(bundle.version) ||
      bundle.version < 1 ||
      bundle.version < pinned.minTrustVersion ||
      bundle.profile !== "pq-strict-v1"
    )
      throw fail(403, "Invalid authenticated status trust");
    const signedBy = await thumbprint(pinned.anchor),
      checkpoint = bindingCheckpoint(db.get("checkpoint", "trust"), pinned, signedBy);
    if (
      checkpoint &&
      (bundle.version < checkpoint.version ||
        (bundle.version === checkpoint.version &&
          hash(trustToken) !== checkpoint.digest))
    )
      throw fail(403, "Trust rollback or equivocation");
    const statusToken = await pinnedFetch(statusUrl, [statusUrl]),
      header = decodeProtectedHeader(statusToken),
      trusted = bundle.keys?.find(
        (k) =>
          k.id === header.kid &&
          !k.compromised &&
          k.purposes.includes("status"),
      );
    if (!trusted || header.alg !== "ML-DSA-87")
      throw fail(403, "Untrusted status signer");
    const list = await verifyPq(statusToken, trusted.publicKey, {
      typ: "vc+jwt",
      issuer: c.issuer,
    });
    if (
      !Number.isSafeInteger(list.iat) ||
      !Number.isSafeInteger(list.exp) ||
      list.iat > now() ||
      list.iat < now() - 60 ||
      list.exp <= now() ||
      list.exp - list.iat > 60 ||
      list.id !== c.issuer + "/status/1" ||
      list.credentialSubject?.type !== "BitstringStatusList" ||
      list.credentialSubject.statusPurpose !== "revocation" ||
      !/^u[A-Za-z0-9_-]+$/.test(list.credentialSubject.encodedList)
    )
      throw fail(403, "Stale or invalid authenticated status");
    const bits = gunzipSync(
        Buffer.from(list.credentialSubject.encodedList.slice(1), "base64url"),
        { maxOutputLength: 65536 },
      ),
      index = Number(status.statusListIndex);
    if (
      bits.length < 16384 ||
      index >= bits.length * 8 ||
      bits[Math.floor(index / 8)] & (0x80 >> index % 8)
    )
      throw fail(403, "Credential revoked or status out of bounds");
    db.atomic(() => {
      // The anchor moved while this request was in flight: its bundle proves nothing now.
      const pinnedNow = db.get("authority", "pinned");
      if (!pinnedNow || pinnedNow.adopted.length !== pinned.adopted.length)
        throw fail(403, "Owner anchor changed during the check; retry");
      const current = bindingCheckpoint(db.get("checkpoint", "trust"), pinned, signedBy);
      if (
        current &&
        (bundle.version < current.version ||
          (bundle.version === current.version &&
            hash(trustToken) !== current.digest))
      )
        throw fail(403, "Concurrent trust rollback");
      db.put("checkpoint", "trust", {
        version: bundle.version,
        digest: hash(trustToken),
        anchor: signedBy,
      });
    });
  };
  const callbacks = nativeCallbacks({
    privateKey: createPrivateKey({ format: "jwk", key: key.privateKey }),
    publicJwk: compatPublic(key.publicKey),
  });
  const handler = async (req, res, u) => {
    if (req.method === "GET" && u.pathname === "/health")
      return reply(res, 200, {
        service: "compatibility-verifier",
        profile: COMPAT_PROFILE,
        alg: "ES256",
      });
    if (req.method === "GET" && u.pathname === "/api/transaction") {
      const id = random(),
        session = random(),
        nonce = random(),
        state = random();
      const request = await createPresentationRequest({
        callbacks,
        clientId: "did-org-nz-compat-rp",
        responseUri: c.compatRp + "/response/" + id,
        requestUri: c.compatRp + "/request/" + id,
        nonce,
        state,
        signer: {
          method: "custom",
          kid: "did-org-nz-compat-rp#request-key",
          alg: "ES256",
        },
        alg: "ES256",
      });
      db.put("transaction", id, {
        id,
        session: hash(session),
        nonce,
        state,
        exp: now() + 120,
        used: false,
        request: request.authorizationRequestPayload,
        jws: request.jar.authorizationRequestJwt,
      });
      return reply(
        res,
        200,
        { id, requestUrl: request.authorizationRequest, expiresIn: 120 },
        {
          "set-cookie": `did_compat=${session}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=300`,
        },
      );
    }
    if (req.method === "GET" && u.pathname.startsWith("/request/")) {
      const t = db.get("transaction", u.pathname.split("/").at(-1));
      if (!t || t.used || t.exp < now())
        throw fail(410, "Presentation transaction expired or used");
      return reply(res, 200, t.jws, {
        "content-type": "application/oauth-authz-req+jwt",
      });
    }
    if (req.method === "POST" && u.pathname.startsWith("/response/")) {
      const id = u.pathname.split("/").at(-1),
        t = db.get("transaction", id);
      if (!t || t.used || t.exp < now())
        throw fail(403, "Presentation transaction expired or used");
      const parsed = await parsePresentationResponse({
          request: t.request,
          response: await json(req),
        }),
        vp = parsed.dcql?.presentations?.identity?.[0];
      if (typeof vp !== "string" || vp.length > 100000)
        throw fail(403, "JWT VP required");
      const credential = decodeJwt(vp).vp?.verifiableCredential?.[0];
      if (typeof credential !== "string" || credential.length > 100000)
        throw fail(403, "Credential required");
      const v = (
        await jwtVerify(credential, await importJWK(trustedIssuer, "ES256"), {
          algorithms: ["ES256"],
          issuer: c.compatIssuer,
          typ: "vc+jwt",
          clockTolerance: 0,
        })
      ).payload;
      const holder = compatPublic(v.cnf?.jwk),
        holderDid =
          "did:jwk:" +
          Buffer.from(JSON.stringify(holder)).toString("base64url");
      if (
        v.credentialSubject?.profile !== COMPAT_PROFILE ||
        !/^urn:uuid:/.test(v.credentialSubject?.subjectId) ||
        v.sub !== holderDid ||
        v.credentialSubject.id !== holderDid ||
        v.type?.includes("ApprovedPerson") !== true ||
        v.type?.includes("VerifiableCredential") !== true ||
        !v.credentialSubject.scopes?.includes("compat:demo") ||
        !Number.isSafeInteger(v.exp) ||
        !Number.isSafeInteger(v.iat) ||
        v.iat > now() ||
        Date.parse(v.validUntil) !== v.exp * 1000 ||
        Date.parse(v.validFrom) !== v.iat * 1000
      )
        throw fail(403, "Invalid compatibility credential policy");
      const p = (
        await jwtVerify(vp, await importJWK(holder, "ES256"), {
          algorithms: ["ES256"],
          audience: "did-org-nz-compat-rp",
          clockTolerance: 0,
          maxTokenAge: 120,
        })
      ).payload;
      if (p.nonce !== t.nonce || p.vp?.verifiableCredential?.length !== 1)
        throw fail(403, "Holder nonce or response selection mismatch");
      await currentStatus(v.credentialStatus);
      const accepted = {
        credentialId: v.jti,
        subject: v.credentialSubject.subjectId,
        status: v.credentialStatus,
        exp: Math.min(now() + 300, v.exp),
      };
      db.atomic(() => {
        const current = db.get("transaction", id);
        if (current.used || current.exp < now())
          throw fail(409, "Presentation already consumed");
        db.put("transaction", id, { ...current, used: true, grant: accepted });
        db.audit("compatibility-access-granted", id);
      });
      return reply(res, 200, {
        accepted: true,
        profile: COMPAT_PROFILE,
        permission: "compat:demo",
      });
    }
    if (req.method === "GET" && u.pathname.startsWith("/protected/")) {
      const id = u.pathname.split("/").at(-1),
        t = db.get("transaction", id),
        session = cookies(req).did_compat;
      if (
        !session ||
        !t?.grant ||
        t.session !== hash(session) ||
        t.grant.exp < now()
      )
        throw fail(403, "Bound completed compatibility session required");
      await currentStatus(t.grant.status);
      return reply(res, 200, {
        access: "granted",
        profile: COMPAT_PROFILE,
        permission: "compat:demo",
        message:
          "Classical wallet interoperability demo only. PQ resources remain protected by separate policy.",
      });
    }
    throw fail(404, "Not found");
  };
  return {
    db,
    handler,
    server: c.noListen ? null : listenTls(handler, c, c.compatRp),
  };
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const mode = process.argv[2];
  if (mode === "issuer") startCompatibilityIssuer();
  else if (mode === "verifier") startCompatibilityVerifier();
  else throw Error("compatibility.mjs issuer|verifier");
}
