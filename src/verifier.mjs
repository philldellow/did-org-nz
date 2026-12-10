import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createPrivateKey, randomInt, timingSafeEqual } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { decodeJwt, decodeProtectedHeader } from "jose";
import QRCode from "qrcode";
import { demoStats } from "./demo-stats.mjs";
import { pinnedAuthority } from "./authority-host.mjs";
import { Store } from "./store.mjs";
import {
  ALG,
  PROFILE,
  now,
  random,
  hash,
  publicOnly,
  thumbprint,
  verify,
} from "./crypto.mjs";
import {
  serve,
  reply,
  json,
  cookies,
  asset,
  fail,
  pinnedFetch,
  auditRoute,
} from "./http.mjs";
import {
  createPresentationRequest,
  parsePresentationResponse,
  nativeCallbacks,
  jwkSigner,
} from "./protocol.mjs";
import { VISITOR_TYPE, VISITOR_SCOPE, checkVisitorPolicy } from "./visitor.mjs";

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const hasType = (value, type) => Array.isArray(value) && value.includes(type);
// A phone signs its presentation with its own clock, which is rarely the server's to the second.
// The allowance applies only to holder-signed presentations; replay is prevented by the nonce and
// the single-use transaction, not by these times.
const HOLDER_CLOCK_SKEW = 30;
const boundedTimes = (p, maximumAge, maximumLifetime, skew = 0) => {
  const t = now();
  if (
    !Number.isSafeInteger(p.iat) ||
    !Number.isSafeInteger(p.exp) ||
    p.iat > t + skew ||
    p.exp <= t - skew ||
    p.exp <= p.iat ||
    (maximumAge && t - p.iat > maximumAge + skew) ||
    (maximumLifetime && p.exp - p.iat > maximumLifetime)
  )
    throw fail(403, "Signed object is expired or has invalid time bounds");
};

/** No issuer secrets are read here. The only local private key authenticates verifier requests. */
export function startVerifier(c) {
  const rpCookieName =
    new URL(c.rp).protocol === "https:" ? "__Host-did_rp" : "did_rp";
  const db = new Store(join(c.verifierData || c.data, "verifier.sqlite"));
  const deployment = readJson(join(c.data, "deployment.json"));
  if (deployment.issuer !== c.issuer || deployment.rp !== c.rp)
    throw new Error("Verifier origins differ from its provisioned deployment");
  // The owner anchor is pinned in this relying party's own database on first use. A different
  // provisioned anchor.json is accepted afterwards only when an authenticated succession, signed
  // by the recovery key pinned here, leads from the pinned anchor to it.
  const authority = pinnedAuthority({ data: c.data, db, deploymentId: deployment.id });
  // Pin as early as possible and keep following published continuity material even when no
  // request arrives, so an idle relying party is not left behind by a commitment or succession.
  const follow = () => authority().catch(() => {});
  follow();
  setInterval(follow, 60000).unref();
  const verifier = readJson(join(c.secrets, "verifier", "key.json"));
  const signingCallbacks = nativeCallbacks({
    privateKey: createPrivateKey({ key: verifier.privateKey, format: "jwk" }),
    publicJwk: verifier.publicKey,
  });
  const trustUrl = c.issuerInternal + "/trust.jws";
  const statusUrl = c.issuerInternal + "/status/1";
  const visitorPolicyUrl = c.issuerInternal + "/visitor-policy.jws";
  const count = demoStats(db, c.verifierData || c.data, "verifier");
  const KINDS = {
    human: { type: "ApprovedPerson", scope: "human:demo" },
    machine: { type: "ApprovedMachine", scope: "records:read" },
    visitor: { type: VISITOR_TYPE, scope: VISITOR_SCOPE },
  };
  /**
   * Visitor tokens are accepted only while the issuer publishes a standing visitor policy signed
   * by the owner anchor pinned HERE. No policy, an expired one, one signed by another key, or an
   * older one than already seen: visitor tokens are refused. The trust bundle is not consulted,
   * and a visitor token is never accepted where an approved person is required.
   */
  const visitorAccepted = async () => {
    const refused = () => fail(403, "Visitor tokens are not accepted at the moment");
    let token, policy;
    try {
      token = (await pinnedFetch(visitorPolicyUrl, [visitorPolicyUrl])).trim();
    } catch (error) {
      // "No policy published" is a refusal. Anything else is an outage: the caller retries,
      // and nobody is signed out because the issuer was briefly unreachable.
      if (error?.upstreamStatus === 404) throw refused();
      throw fail(503, "Visitor policy could not be checked; try again");
    }
    const pinned = await authority();
    try {
      policy = await checkVisitorPolicy(token, pinned.anchor, {
        deploymentId: deployment.id,
        issuer: c.issuer,
      });
    } catch {
      throw refused();
    }
    db.atomic(() => {
      const floor = db.get("trust", "visitor-policy");
      if (floor && (floor.iat > policy.iat || (floor.iat === policy.iat && floor.nonce !== policy.nonce)))
        throw refused();
      if (!floor || floor.nonce !== policy.nonce)
        db.put("trust", "visitor-policy", { iat: policy.iat, nonce: policy.nonce });
    });
    return policy;
  };

  const trust = async () => {
    const pinned = await authority(),
      anchor = pinned.anchor;
    const token = await pinnedFetch(trustUrl, [trustUrl]);
    const bundle = await verify(token, anchor, {
      typ: "trust-bundle+jwt",
      issuer: deployment.id,
    });
    const provisionedToken = readFileSync(join(c.data, "trust.jws"), "utf8");
    const provisioned = await verify(provisionedToken, anchor, {
      typ: "trust-bundle+jwt",
      issuer: deployment.id,
    });
    if (
      bundle.version < provisioned.version ||
      (bundle.version === provisioned.version &&
        hash(token) !== hash(provisionedToken))
    )
      throw fail(403, "Trust bundle is older than the provisioned checkpoint");
    if (bundle.version < pinned.minTrustVersion)
      throw fail(403, "Trust bundle predates the owner anchor succession");
    boundedTimes(bundle);
    if (
      bundle.deploymentId !== deployment.id ||
      bundle.issuer !== c.issuer ||
      bundle.profile !== PROFILE ||
      !Number.isSafeInteger(bundle.version) ||
      bundle.version < 1 ||
      !Array.isArray(bundle.algorithms) ||
      !bundle.algorithms.includes(ALG) ||
      !Array.isArray(bundle.keys)
    )
      throw fail(
        403,
        "Trust bundle does not authorise this deployment and strict profile",
      );
    if (
      !Number.isInteger(bundle.policy?.maxStatusAge) ||
      bundle.policy.maxStatusAge < 1 ||
      bundle.policy.maxStatusAge > 60 ||
      !Number.isInteger(bundle.policy?.grantLifetime) ||
      bundle.policy.grantLifetime < 1 ||
      bundle.policy.grantLifetime > 300 ||
      !Number.isInteger(bundle.policy?.transactionLifetime) ||
      bundle.policy.transactionLifetime < 1 ||
      bundle.policy.transactionLifetime > 120 ||
      !Array.isArray(bundle.policy?.credentialTypes)
    )
      throw fail(403, "Trust policy exceeds the relying party security limits");
    const digest = hash(token),
      signedBy = await thumbprint(anchor);
    db.atomic(() => {
      const stored = db.get("trust", "checkpoint");
      // A checkpoint is a statement by one anchor. Versions shown by a retired anchor must not
      // bind its successor, or the retired key could block the succession for ever; the
      // succession's own minimum trust version is the floor across the change.
      const latest =
        stored && (stored.anchor ?? (pinned.adopted.length ? null : signedBy)) === signedBy
          ? stored
          : null;
      if (
        latest &&
        (latest.version > bundle.version ||
          (latest.version === bundle.version && latest.digest !== digest))
      )
        throw fail(403, "Trust rollback or conflicting version rejected");
      db.put("trust", "checkpoint", {
        version: bundle.version,
        digest,
        anchor: signedBy,
      });
    });
    return bundle;
  };

  const signedByIssuer = async (token, bundle, purpose) => {
    if (typeof token !== "string" || token.length > 100000)
      throw fail(403, "Invalid signed credential");
    const h = decodeProtectedHeader(token);
    if (
      h.alg !== ALG ||
      h.typ !== "vc+jwt" ||
      typeof h.kid !== "string" ||
      h.jwk ||
      h.jku ||
      h.x5u ||
      h.x5c
    )
      throw fail(
        403,
        "Credential algorithm or key identification is not allowed",
      );
    const key = bundle.keys.find(
      (k) =>
        k.id === h.kid &&
        k.compromised === false &&
        k.purposes?.includes(purpose),
    );
    if (!key)
      throw fail(
        403,
        "Issuer signing key is untrusted, disabled or compromised",
      );
    return verify(token, publicOnly(key.publicKey), {
      typ: "vc+jwt",
      issuer: c.issuer,
    });
  };

  const credential = async (token, kind, scope) => {
    const bundle = await trust();
    const vc = await signedByIssuer(token, bundle, "credential");
    boundedTimes(vc);
    if (
      !Number.isSafeInteger(vc.nbf) ||
      vc.nbf > now() ||
      Date.parse(vc.validFrom) !== vc.nbf * 1000 ||
      Date.parse(vc.validUntil) !== vc.exp * 1000
    )
      throw fail(403, "Credential validity metadata is inconsistent");
    if (!Object.hasOwn(KINDS, kind) || KINDS[kind].scope !== scope)
      throw fail(403, "Credential type or issuer does not meet access policy");
    const type = KINDS[kind].type;
    const visitorPolicy = kind === "visitor" ? await visitorAccepted() : null;
    // Exactly one of the three types, so no credential can be read as two kinds.
    if (Object.values(KINDS).filter((k) => hasType(vc.type, k.type)).length !== 1)
      throw fail(403, "Credential type or issuer does not meet access policy");
    if (
      !hasType(vc.type, "VerifiableCredential") ||
      !hasType(vc.type, type) ||
      (kind === "visitor" ? !visitorPolicy : !bundle.policy.credentialTypes.includes(type)) ||
      !hasType(vc["@context"], "https://www.w3.org/ns/credentials/v2") ||
      vc.issuer !== c.issuer ||
      vc.id !== vc.jti ||
      typeof vc.jti !== "string"
    )
      throw fail(403, "Credential type or issuer does not meet access policy");
    const s = vc.credentialSubject;
    if (
      !s ||
      typeof s.id !== "string" ||
      s.id !== vc.sub ||
      s.profile !== PROFILE ||
      !Array.isArray(s.scopes) ||
      !s.scopes.includes(scope) ||
      typeof s.assurance !== "string" ||
      typeof s.approvalRecord !== "string"
    )
      throw fail(
        403,
        "Credential claims, approval or scope do not meet access policy",
      );
    // A visitor token is good only under the very policy it was issued under, and only as that
      // policy describes it. Replacing the policy ends the tokens issued under the old one.
    if (
      visitorPolicy &&
      (s.approvalRecord !== visitorPolicy.nonce ||
        s.assurance !== visitorPolicy.assurance ||
        s.scopes.length !== 1 ||
        vc.exp - vc.iat > visitorPolicy.validitySeconds)
    )
      throw fail(403, "Visitor token was not issued under the current visitor policy");
    if (
      kind === "machine" &&
      (typeof s.owner !== "string" ||
        !s.owner ||
        typeof s.purpose !== "string" ||
        !s.purpose)
    )
      throw fail(403, "Machine responsible owner and purpose are required");
    const holderKey = publicOnly(vc.cnf?.jwk || {});
    const status = vc.credentialStatus;
    if (
      !status ||
      status.type !== "BitstringStatusListEntry" ||
      status.statusPurpose !== "revocation" ||
      status.statusListCredential !== c.issuer + "/status/1" ||
      !/^(0|[1-9][0-9]{0,5})$/.test(status.statusListIndex)
    )
      throw fail(403, "Credential status reference is not explicitly trusted");
    const index = Number(status.statusListIndex);
    if (status.id !== c.issuer + "/status/1#" + index)
      throw fail(403, "Credential status entry binding is invalid");
    const list = await signedByIssuer(
      await pinnedFetch(statusUrl, [statusUrl]),
      bundle,
      "status",
    );
    boundedTimes(list, Math.min(60, bundle.policy.maxStatusAge), 60);
    if (
      Date.parse(list.validFrom) !== list.iat * 1000 ||
      Date.parse(list.validUntil) !== list.exp * 1000
    )
      throw fail(403, "Status validity metadata is inconsistent");
    const ls = list.credentialSubject;
    if (
      list.id !== c.issuer + "/status/1" ||
      list.issuer !== c.issuer ||
      !hasType(list.type, "VerifiableCredential") ||
      !hasType(list.type, "BitstringStatusListCredential") ||
      !hasType(list["@context"], "https://www.w3.org/ns/credentials/v2") ||
      ls?.id !== c.issuer + "/status/1#list" ||
      ls.type !== "BitstringStatusList" ||
      ls.statusPurpose !== "revocation" ||
      typeof ls.encodedList !== "string" ||
      !/^u[A-Za-z0-9_-]+$/.test(ls.encodedList) ||
      ls.encodedList.length > 100000
    )
      throw fail(403, "Authenticated status list is invalid");
    let bits;
    try {
      bits = gunzipSync(Buffer.from(ls.encodedList.slice(1), "base64url"), {
        maxOutputLength: 65536,
      });
    } catch {
      throw fail(403, "Status list encoding is invalid or too large");
    }
    if (bits.length < 16384 || index >= bits.length * 8)
      throw fail(403, "Status index is outside the authenticated list");
    if ((bits[Math.floor(index / 8)] & (1 << (7 - (index % 8)))) !== 0)
      throw fail(403, "Credential is revoked");
    return {
      vc,
      holderKey,
      holderThumbprint: await thumbprint(holderKey),
      bundle,
    };
  };

  const session = (req) => {
    const key = hash(cookies(req)[rpCookieName] || "");
    const value = db.get("rp-session", key);
    if (!value || value.exp <= now())
      throw fail(401, "Start a new presentation in this browser");
    return { key, ...value };
  };
  const grantCookie = (token) =>
    `${rpCookieName}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=300${new URL(c.rp).protocol === "https:" ? "; Secure" : ""}`;

  const makeTransaction = async (req, res, body = {}) => {
    if (body.kind !== undefined && !["human", "machine"].includes(body.kind))
      throw fail(400, "Unsupported subject kind");
    let kind = body.kind || "human";
    // Which credential an application's sign-in asks for is the application's registration, never
    // something the browser chooses. Only an operator-registered application can ask for a visitor token.
    if (body.interaction !== undefined) {
      if (kind !== "human") throw fail(400, "Unsupported subject kind");
      if (typeof body.interaction === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(body.interaction) && oidc) {
        const pending = await oidc.provider.Interaction.find(body.interaction);
        const client = pending && (await oidc.provider.Client.find(pending.params?.client_id));
        if (client) kind = clientKind(client);
      }
    }
    if (kind === "visitor") count("unlockRequested");
    const scope = body.scope || KINDS[kind].scope;
    if (scope !== KINDS[kind].scope)
      throw fail(403, "Requested scope is not allowed");
    const bundle = await trust();
    if (
      bundle.verifier?.id !== c.rp ||
      (await thumbprint(bundle.verifier.publicKey)) !==
        (await thumbprint(verifier.publicKey))
    )
      throw fail(
        403,
        "Verifier request key is not authorised by the pinned trust bundle",
      );
    const id = random(),
      nonce = random(),
      t = now();
    let browser;
    if (kind !== "machine") {
      const token = random();
      browser = hash(token);
      // A sign-in started from an OpenID interaction is usable only for that interaction.
      if (body.interaction !== undefined && (typeof body.interaction !== "string" || !/^[A-Za-z0-9_-]{16,64}$/.test(body.interaction)))
        throw fail(400, "Invalid sign-in interaction");
      db.put("rp-session", browser, {
        exp: t + 300,
        ...(body.interaction ? { interaction: body.interaction } : {}),
      });
      res.setHeader("set-cookie", grantCookie(token));
    }
    const requestUri = c.rp + "/request/" + id;
    const request = await createPresentationRequest({
      callbacks: signingCallbacks,
      clientId: c.rp,
      responseUri: c.rp + "/response",
      requestUri,
      nonce,
      state: id,
      signer: jwkSigner(verifier.publicKey),
      type: KINDS[kind].type,
    });
    const jarToken =
      request.jar?.authorizationRequestJwt ||
      request.jar?.requestObjectJwt ||
      request.jar?.jwt;
    if (!jarToken)
      throw fail(503, "Signed verifier request could not be generated");
    const tx = {
      id,
      nonce,
      kind,
      scope,
      browser,
      exp: t + bundle.policy.transactionLifetime,
      used: false,
      request: request.authorizationRequestPayload,
      requestJwt: jarToken,
    };
    db.put("transaction", id, tx);
    const walletUrl =
      c.wallet + "/?request_uri=" + encodeURIComponent(requestUri);
    return reply(res, 201, {
      id,
      request_uri: requestUri,
      walletUrl,
      expiresAt: tx.exp,
      qr: "/qr/" + id,
      authorizationRequest: request.authorizationRequest,
    });
  };

  const present = async (req, res) => {
    const body = await json(req);
    if (typeof body.vp_token === "string" && body.vp_token.startsWith("{")) {
      try {
        body.vp_token = JSON.parse(body.vp_token);
      } catch {
        throw fail(400, "Invalid presentation response");
      }
    }
    const tx = db.get("transaction", body.state);
    if (!tx || tx.exp <= now() || tx.used)
      throw fail(
        409,
        "Presentation transaction expired, unknown or already used",
      );
    await parsePresentationResponse({ request: tx.request, response: body });
    if (
      !body.vp_token ||
      Object.keys(body.vp_token).length !== 1 ||
      !Array.isArray(body.vp_token.identity) ||
      body.vp_token.identity.length !== 1 ||
      typeof body.vp_token.identity[0] !== "string"
    )
      throw fail(403, "One holder-bound identity presentation is required");
    const token = body.vp_token.identity[0];
    if (token.length > 140000) throw fail(413, "Presentation is too large");
    const untrusted = decodeJwt(token);
    if (
      !hasType(untrusted.vp?.type, "VerifiablePresentation") ||
      !Array.isArray(untrusted.vp?.verifiableCredential) ||
      untrusted.vp.verifiableCredential.length !== 1
    )
      throw fail(
        403,
        "A verifiable presentation with one credential is required",
      );
    const identityToken = untrusted.vp.verifiableCredential[0];
    const checked = await credential(identityToken, tx.kind, tx.scope);
    const vp = await verify(token, checked.holderKey, {
      typ: "vp+jwt",
      audience: c.rp,
      issuer: checked.holderThumbprint,
      maxTokenAge: "2m",
      clockTolerance: HOLDER_CLOCK_SKEW,
    });
    boundedTimes(vp, 120, 120, HOLDER_CLOCK_SKEW);
    if (
      vp.nonce !== tx.nonce ||
      vp.vp.holder !== checked.vc.sub ||
      !hasType(vp.vp["@context"], "https://www.w3.org/ns/credentials/v2")
    )
      throw fail(403, "Holder, verifier or nonce binding failed");
    const grantToken = tx.kind === "machine" ? random() : undefined;
    const inBrowser = tx.kind !== "machine";
    // A provider sign-in is finished only by typing a code that this wallet alone is told, into
    // the browser that started it. Someone who sent their own QR to another person holds the
    // browser but not the code. See docs/OIDC-PROVIDER.md (QR swapping).
    let confirmation;
    if (inBrowser) {
      const uid = db.get("rp-session", tx.browser)?.interaction;
      if (uid) {
        const pending = oidc && (await oidc.provider.Interaction.find(uid));
        const client = pending && (await oidc.provider.Client.find(pending.params?.client_id));
        if (!client || clientKind(client) !== tx.kind)
          throw fail(410, "This sign-in has expired. Start again from the application.", "request_expired");
        confirmation = {
          code: String(randomInt(1000000)).padStart(6, "0"),
          application: String(client.clientName || client.clientId).slice(0, 80),
        };
      }
    }
    const expires = Math.min(
      now() + checked.bundle.policy.grantLifetime,
      checked.vc.exp,
    );
    db.atomic(() => {
      const current = db.get("transaction", tx.id);
      if (!current || current.used || current.exp <= now())
        throw fail(409, "Presentation transaction already used or expired");
      const grant = {
        credential: identityToken,
        kind: tx.kind,
        scope: tx.scope,
        holderThumbprint: checked.holderThumbprint,
        exp: expires,
      };
      if (inBrowser) {
        const browser = db.get("rp-session", tx.browser);
        if (!browser || browser.exp <= now())
          throw fail(403, "Initiating browser session expired");
        if (!!browser.interaction !== !!confirmation)
          throw fail(409, "Presentation transaction already used or expired");
        db.put("rp-session", tx.browser, {
          ...browser,
          ...grant,
          ...(confirmation ? { confirm: hash("oidc-confirm:" + confirmation.code), confirmTries: 0 } : {}),
          exp: Math.min(browser.exp, expires),
        });
      } else db.put("machine-grant", hash(grantToken), grant);
      db.put("transaction", tx.id, {
        ...current,
        used: true,
        completedAt: now(),
      });
      db.audit("presentation-accepted", tx.id);
      if (tx.kind === "visitor") count("walletApproved");
    });
    return reply(
      res,
      200,
      inBrowser
        ? { ok: true, ...(confirmation ? { confirmation } : {}) }
        : {
            ok: true,
            grant: grantToken,
            access_token: grantToken,
            token_type: "DPoP",
            expires_in: expires - now(),
            scope: tx.scope,
          },
    );
  };

  const machineAccess = async (req) => {
    const match = /^DPoP ([A-Za-z0-9_-]{43})$/.exec(
      req.headers.authorization || "",
    );
    if (!match) throw fail(401, "DPoP bound access grant required");
    const token = match[1],
      grant = db.get("machine-grant", hash(token));
    if (
      !grant ||
      grant.exp <= now() ||
      grant.kind !== "machine" ||
      grant.scope !== "records:read"
    )
      throw fail(403, "Machine grant expired or scope denied");
    const checked = await credential(
      grant.credential,
      "machine",
      "records:read",
    );
    const proofToken = req.headers.dpop;
    if (typeof proofToken !== "string")
      throw fail(401, "Machine holder DPoP proof required");
    const h = decodeProtectedHeader(proofToken);
    if (
      h.typ !== "dpop+jwt" ||
      h.alg !== ALG ||
      !h.jwk ||
      h.jwk.priv ||
      h.jwk.d ||
      h.jku ||
      h.x5u ||
      h.x5c
    )
      throw fail(403, "DPoP proof header is not allowed");
    const key = publicOnly(h.jwk);
    if (
      (await thumbprint(key)) !== checked.holderThumbprint ||
      checked.holderThumbprint !== grant.holderThumbprint
    )
      throw fail(403, "DPoP holder key does not match the access grant");
    const proof = await verify(proofToken, key, { typ: "dpop+jwt" });
    if (
      !Number.isSafeInteger(proof.iat) ||
      proof.iat > now() ||
      now() - proof.iat > 60 ||
      typeof proof.jti !== "string" ||
      proof.jti.length < 16 ||
      proof.jti.length > 200 ||
      proof.htm !== req.method ||
      proof.htu !== c.rp + "/api/records" ||
      proof.ath !== hash(token)
    )
      throw fail(403, "DPoP request, token or time binding failed");
    db.atomic(() => {
      const replay = hash(checked.holderThumbprint + ":" + proof.jti);
      if (db.get("dpop-replay", replay))
        throw fail(409, "DPoP proof already used");
      for (const entry of db.list("dpop-replay"))
        if (entry.exp < now()) db.delete("dpop-replay", entry.id);
      db.put("dpop-replay", replay, { id: replay, exp: now() + 120 });
    });
    return checked;
  };

  // OpenID Connect provider: off unless switched on and provisioned. docs/OIDC-PROVIDER.md.
  // Loaded only when enabled, so a deployment without the provider needs neither its
  // dependency nor its keys. A provisioning error stops the service instead of serving without it.
  const OIDC_MOUNT = "/oidc";
  let oidc, forcePublicOrigin, endAccountAuthority;
  // "visitor" only for an application the operator registered that way; everything else needs an approved person.
  const clientKind = (client) => (client?.metadata?.().did_policy === "visitor" ? "visitor" : "human");
  const oidcReady = !c.oidc ? null : import("./provider.mjs").then((module) => {
    const { createProvider, loadProviderKeys, mountProvider, sweepProviderRecords } = module;
    endAccountAuthority = module.endAccountAuthority;
    forcePublicOrigin = module.forcePublicOrigin;
    const provider = createProvider({
      issuer: c.rp + OIDC_MOUNT,
      db,
      keys: loadProviderKeys(c.secrets),
      // Called for every token, refresh and userinfo response: the credential presented at
      // sign-in must still pass the full strict check (trust, time, revocation status) NOW.
      account: async (sub, client) => {
        const record = db.get("oidc-account", sub);
        if (!record) return undefined;
        const kind = record.kind === "visitor" ? "visitor" : "human";
        // Someone signed in with a visitor token does not exist for an application that needs an
        // approved person, whatever browser session they hold. Unknown application: the same.
        // The reverse holds too: an approved person is not silently signed in to a visitor
        // application; each kind of application asks for its own kind of credential.
        if (kind !== clientKind(client)) return undefined;
        try {
          const checked = await credential(record.credential, kind, KINDS[kind].scope);
          if (checked.vc.sub !== sub) return undefined;
          const subject = checked.vc.credentialSubject;
          return {
            credentialType: KINDS[kind].type,
            assurance: subject.assurance,
            name: typeof subject.displayName === "string" ? subject.displayName : undefined,
          };
        } catch (error) {
          // Only a definite policy refusal (revoked, expired, untrusted) ends access. An issuer
          // or status outage is an error the application retries, not a sign-out.
          if (error?.status === 403) return undefined;
          throw error;
        }
      },
    });
    provider.on("server_error", () => db.audit("oidc-server-error", "provider", "500"));
    const sweep = setInterval(() => {
      try {
        sweepProviderRecords(db);
      } catch {
        // Busy or closing; expired records are never returned anyway. Recorded so that a sweep
        // that never succeeds is visible.
        try {
          db.audit("oidc-sweep-failed", "provider", "error");
        } catch {
          /* closing */
        }
      }
    }, 600000);
    sweep.unref();
    oidc = { provider, mounted: mountProvider(provider, c.rp), sweep, listGrants: module.listGrants, revokeGrant: module.revokeGrant };
    return oidc;
  });
  oidcReady?.catch((error) =>
    setImmediate(() => {
      throw error;
    }),
  );
  const interaction = async (req, res, u) => {
    const [, , uid, action] = u.pathname.split("/");
    if (!/^[A-Za-z0-9_-]{16,64}$/.test(uid || "")) throw fail(404, "Not found");
    if (req.method === "GET" && action === undefined)
      return asset(res, "public", "/oidc.html");
    forcePublicOrigin(req, c.rp);
    let details;
    try {
      details = await oidc.provider.interactionDetails(req, res);
    } catch (error) {
      if (error?.name !== "SessionNotFound") throw fail(503, "Sign-in is temporarily unavailable");
      throw fail(410, "This sign-in has expired. Return to the application and start again.");
    }
    if (details.uid !== uid) throw fail(404, "Not found");
    const client = await oidc.provider.Client.find(details.params.client_id);
    if (!client) throw fail(400, "Unknown application");
    if (req.method === "GET" && action === "details")
      return reply(res, 200, {
        prompt: details.prompt.name,
        application: client.clientName || client.clientId,
        clientId: client.clientId,
        tokenAlgorithm: client.idTokenSignedResponseAlg,
        credential: clientKind(client),
        scopes: String(details.params.scope || "").split(" ").filter(Boolean),
      });
    if (req.method !== "POST") throw fail(404, "Not found");
    const body = await json(req);
    const finish = async (result, merge) =>
      reply(res, 200, {
        redirect: await oidc.provider.interactionResult(req, res, result, {
          mergeWithLastSubmission: merge,
        }),
      });
    if (action === "cancel") {
      db.audit("oidc-interaction-cancelled", client.clientId);
      return finish({ error: "access_denied", error_description: "The person declined" }, false);
    }
    if (action === "login") {
      if (details.prompt.name !== "login") throw fail(409, "Sign-in is not pending");
      const s = session(req);
      const kind = clientKind(client);
      if (!s.credential || s.kind !== kind || s.interaction !== uid)
        throw fail(403, "Complete the wallet sign-in for this request first");
      // The code the wallet displayed. Three wrong attempts end this wallet sign-in.
      const offered = Buffer.from(hash("oidc-confirm:" + (typeof body?.code === "string" ? body.code : ""))),
        right = typeof s.confirm === "string" && /^[0-9]{6}$/.test(body?.code || "") &&
          timingSafeEqual(offered, Buffer.from(s.confirm));
      if (!right) {
        const left = db.atomic(() => {
          const current = db.get("rp-session", s.key);
          if (!current) return 0;
          const tries = (current.confirmTries || 0) + 1;
          if (tries >= 3) db.delete("rp-session", s.key);
          else db.put("rp-session", s.key, { ...current, confirmTries: tries });
          return 3 - tries;
        });
        db.audit("oidc-confirmation-wrong", client.clientId);
        if (kind === "visitor") count("wrongCode");
        throw fail(403, left > 0
          ? "That code does not match the one on your phone. Check it and try again."
          : "Too many wrong codes. Create a new QR and start again.", left > 0 ? "confirmation_wrong" : "confirmation_locked");
      }
      const checked = await credential(s.credential, kind, KINDS[kind].scope);
      // One presentation, one provider sign-in.
      db.atomic(() => {
        if (!db.delete("rp-session", s.key)) throw fail(409, "Wallet sign-in already used");
        // A different credential for the same person means loss-and-reissue or renewal:
        // whatever was obtained with the previous one ends here, before the new sign-in.
        const previous = db.get("oidc-account", checked.vc.sub);
        // A demonstration visitor has one sign-in at a time, so an anonymous token holder cannot
        // pile up sessions and grants by signing in over and over.
        if (previous && (previous.credentialId !== checked.vc.jti || kind === "visitor")) {
          endAccountAuthority(db, checked.vc.sub, { keepInteraction: uid, keepSession: details.session?.uid || "" });
          db.audit("oidc-account-credential-changed", client.clientId);
        }
        db.put("oidc-account", checked.vc.sub, {
          credentialId: checked.vc.jti,
          credential: s.credential,
          kind,
          holderThumbprint: checked.holderThumbprint,
          updated: now(),
        });
      });
      db.audit("oidc-login", client.clientId);
      if (kind === "visitor") count("unlocked");
      return finish({ login: { accountId: checked.vc.sub, ts: now() } }, false);
    }
    if (action === "consent") {
      if (details.prompt.name !== "consent" || body?.allow !== true)
        throw fail(409, "Consent is not pending");
      if (!details.session?.accountId) throw fail(409, "Sign in first");
      const grant = details.grantId
        ? await oidc.provider.Grant.find(details.grantId)
        : new oidc.provider.Grant({
            accountId: details.session.accountId,
            clientId: client.clientId,
          });
      if (!grant) throw fail(410, "This sign-in has expired. Return to the application and start again.");
      const missing = details.prompt.details;
      if (missing.missingOIDCScope) grant.addOIDCScope(missing.missingOIDCScope.join(" "));
      if (missing.missingOIDCClaims) grant.addOIDCClaims(missing.missingOIDCClaims);
      if (missing.missingResourceScopes) throw fail(403, "Resource scopes are not offered");
      db.audit("oidc-consent", client.clientId);
      return finish({ consent: { grantId: await grant.save() } }, true);
    }
    throw fail(404, "Not found");
  };

  // Where a signed-in person sees which applications hold access and withdraws it. The person is
  // whoever the provider's own browser session says; nothing here accepts an identifier from the page.
  const grants = async (req, res, u) => {
    if (req.method === "GET" && u.pathname === "/grants") return asset(res, "public", "/oidc-grants.html");
    if (req.method === "GET" && u.pathname === "/oidc-grants.js") return asset(res, "public", "/oidc-grants.js");
    forcePublicOrigin(req, c.rp);
    const browser = await oidc.provider.Session.get(oidc.provider.app.createContext(req, res));
    const sub = browser?.accountId;
    if (req.method === "GET" && u.pathname === "/grants/list") {
      if (!sub) return reply(res, 200, { signedIn: false, applications: [] });
      const applications = [];
      for (const g of oidc.listGrants(db, sub)) {
        const client = await oidc.provider.Client.find(g.clientId);
        applications.push({
          grantId: g.grantId,
          application: client ? client.clientName || client.clientId : g.clientId + " (removed)",
          scopes: g.scopes,
          granted: g.granted,
          expires: g.expires,
        });
      }
      return reply(res, 200, { signedIn: true, applications });
    }
    if (req.method === "POST" && u.pathname === "/grants/revoke") {
      // A browser always sends Origin on a cross-site POST; a missing one here is not a browser form.
      if (req.headers.origin !== c.rp) throw fail(403, "Untrusted browser origin");
      if (!sub) throw fail(401, "Sign in first");
      const body = await json(req);
      if (!oidc.revokeGrant(db, sub, body?.grantId)) throw fail(404, "No such access for you");
      db.audit("oidc-grant-withdrawn", "by-person");
      return reply(res, 200, { withdrawn: true });
    }
    throw fail(404, "Not found");
  };
  const server = serve(
    async (req, res, u) => {
      if (oidcReady) await oidcReady;
      if (oidc && (u.pathname.startsWith(OIDC_MOUNT + "/") || u.pathname.startsWith("/interaction/"))) {
        // The wallet origin is allowed to call the presentation API, not the provider.
        if (req.headers.origin && req.headers.origin !== c.rp)
          throw fail(403, "Untrusted browser origin");
        return u.pathname.startsWith(OIDC_MOUNT + "/") ? oidc.mounted(req, res) : interaction(req, res, u);
      }
      if (oidc && req.method === "GET" && u.pathname === "/oidc.js")
        return asset(res, "public", "/oidc.js");
      if (oidc && (u.pathname === "/grants" || u.pathname.startsWith("/grants/") || u.pathname === "/oidc-grants.js")) {
        if (req.headers.origin && req.headers.origin !== c.rp)
          throw fail(403, "Untrusted browser origin");
        return grants(req, res, u);
      }
      if (req.method === "GET" && u.pathname === "/health")
        return reply(res, 200, {
          status: "ok",
          service: "verifier",
          profile: PROFILE,
        });
      if (req.method === "GET" && u.pathname === "/api/config")
        return reply(res, 200, {
          issuer: c.issuer,
          wallet: c.wallet,
          rp: c.rp,
          algorithm: ALG,
          profile: PROFILE,
          deploymentId: deployment.id,
          verifierKey: verifier.publicKey,
          syntheticDemo: c.demo,
        });
      if (req.method === "GET" && u.pathname === "/api/presentation")
        return makeTransaction(req, res);
      if (req.method === "POST" && u.pathname === "/api/presentation")
        return makeTransaction(req, res, await json(req));
      if (req.method === "POST" && u.pathname === "/response")
        return present(req, res);
      if (req.method === "GET" && u.pathname.startsWith("/api/presentation/")) {
        const s = session(req),
          tx = db.get("transaction", u.pathname.split("/").at(-1));
        if (!tx || tx.browser !== s.key)
          throw fail(404, "Presentation not found for this browser");
        if (tx.exp <= now() && !tx.used)
          throw fail(410, "Presentation expired");
        return reply(res, 200, {
          complete: !!tx.used,
          done: !!tx.used,
          status: tx.used ? "completed" : "pending",
          expiresAt: tx.exp,
        });
      }
      if (req.method === "GET" && u.pathname.startsWith("/request/")) {
        const tx = db.get("transaction", u.pathname.split("/").at(-1));
        if (!tx) throw fail(404, "This sign-in request is no longer available. Create a new QR on your computer.", "request_unknown");
        if (tx.used) throw fail(410, "This QR has already been used. Check the computer that created it, or start a new sign-in.", "request_used");
        if (tx.exp <= now()) throw fail(410, "This QR has expired. Create a new QR on your computer and scan it.", "request_expired");
        return reply(res, 200, tx.requestJwt, {
          "content-type": "application/oauth-authz-req+jwt",
        });
      }
      if (req.method === "GET" && u.pathname.startsWith("/qr/")) {
        const tx = db.get("transaction", u.pathname.split("/").at(-1));
        if (!tx) throw fail(404, "This sign-in request is no longer available. Create a new QR on your computer.", "request_unknown");
        if (tx.used) throw fail(410, "This QR has already been used. Check the computer that created it, or start a new sign-in.", "request_used");
        if (tx.exp <= now()) throw fail(410, "This QR has expired. Create a new QR on your computer and scan it.", "request_expired");
        const svg = await QRCode.toString(
          c.wallet +
            "/?request_uri=" +
            encodeURIComponent(c.rp + "/request/" + tx.id),
          { type: "svg", errorCorrectionLevel: "M", margin: 2 },
        );
        return reply(res, 200, svg, { "content-type": "image/svg+xml" });
      }
      if (req.method === "GET" && u.pathname === "/protected") {
        const s = session(req);
        // A presentation made for an OpenID sign-in is for that sign-in only.
        if (!s.credential || s.kind !== "human" || s.scope !== "human:demo" || s.interaction)
          throw fail(403, "Approved holder presentation required");
        await credential(s.credential, "human", "human:demo");
        db.audit("human-access-granted", hash(s.key));
        return reply(
          res,
          200,
          '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/style.css"><title>Protected — did.org.nz</title><main><h1>Access granted</h1><p>This page is protected by server-side verification of an approved person credential, PQ holder proof, configured issuer trust and current authenticated status.</p><p>Credential and session expiry, revocation and compromised keys are checked for every visit.</p><a href="/">Back to verification</a></main></html>',
          { "content-type": "text/html; charset=utf-8" },
        );
      }
      if (req.method === "GET" && u.pathname === "/api/records") {
        await machineAccess(req);
        db.audit("machine-record-read", "synthetic-record");
        return reply(res, 200, {
          records: [
            {
              id: "demo-001",
              message: "Approved machine read access succeeded",
              synthetic: true,
            },
          ],
          scope: "records:read",
        });
      }
      if (
        u.pathname === "/api/admin" ||
        (u.pathname === "/api/records" && req.method !== "GET")
      )
        throw fail(
          403,
          "Machine read scope does not permit administration or writes",
        );
      if (req.method === "GET" && u.pathname === "/llms.txt")
        return asset(res, "public", "/llms.txt");
      if (req.method === "GET" && ["/favicon.svg", "/favicon.ico"].includes(u.pathname))
        return asset(res, "public", "/favicon.svg");
      if (req.method === "GET" && u.pathname === "/")
        return asset(res, "public", "/rp.html");
      if (
        req.method === "GET" &&
        ["/rp.js", "/common.js", "/style.css"].includes(u.pathname)
      )
        return asset(res, "public", u.pathname);
      throw fail(404, "Not found");
    },
    {
      port: c.rpPort,
      host: c.host,
      origins: [c.rp, c.wallet],
      onError: (req, e) => {
        db.audit(
          "access-request-denied",
          auditRoute(req),
          String(e.status || 400),
        );
        if (e.status === 429) count("busyRefusals");
      },
    },
  );
  return { server, db, trust, oidcReady };
}
