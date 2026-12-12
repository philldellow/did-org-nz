// Small, local teaching flow. These JWTs are not an OpenID4VCI/OpenID4VP profile.
// Each caller supplies its own key. The verifier receives only the issuer public key.
import { randomBytes } from "node:crypto";
import { SignJWT, decodeJwt, exportJWK, generateKeyPair, importJWK, jwtVerify } from "jose";

const ALG = "ML-DSA-87";
const ISSUER = "https://example.invalid/issuer";
const VERIFIER = "https://example.invalid/locked-page";
const SCOPE = "visitor:demo";
const TYPE = "DemoVisitor";
const random = () => randomBytes(24).toString("base64url");
const ensure = (condition, message) => { if (!condition) throw new Error(message); };

export async function newKeyPair() {
  return generateKeyPair(ALG);
}

export async function issueVisitor(issuerPrivateKey, holderPublicKey, at = Math.floor(Date.now() / 1000)) {
  const holder = await exportJWK(holderPublicKey);
  ensure(holder.kty === "AKP" && holder.alg === ALG && typeof holder.pub === "string", "PQ holder key required");
  return new SignJWT({ type: TYPE, scope: SCOPE, cnf: { jwk: holder }, assurance: "Self-registered demo visitor; nobody vouched for this person." })
    .setProtectedHeader({ alg: ALG, typ: "demo-visitor+jwt" })
    .setIssuer(ISSUER).setSubject("demo:" + random()).setIssuedAt(at).setExpirationTime(at + 300)
    .sign(issuerPrivateKey);
}

export async function presentVisitor(holderPrivateKey, credential, request, at = Math.floor(Date.now() / 1000)) {
  ensure(request?.audience === VERIFIER && typeof request.nonce === "string", "Invalid request");
  return new SignJWT({ credential, nonce: request.nonce })
    .setProtectedHeader({ alg: ALG, typ: "demo-presentation+jwt" })
    .setAudience(request.audience).setIssuedAt(at).setExpirationTime(at + 60)
    .sign(holderPrivateKey);
}

export function makeVerifier(issuerPublicKey) {
  // The issuer's public key is pinned here, out of band. Never fetch a replacement from a token.
  const pending = new Set();
  const request = () => {
    const nonce = random();
    pending.add(nonce);
    return { audience: VERIFIER, nonce };
  };
  const check = async (presentation, expected) => {
    ensure(expected?.audience === VERIFIER && pending.has(expected.nonce), "Unknown request");
    // The credential is untrusted until its issuer signature is checked. Decode only
    // to locate the claimed holder key; that key cannot confer issuer authority.
    const claimed = decodeJwt(presentation);
    ensure(typeof claimed.credential === "string", "Missing credential");
    const credential = await jwtVerify(claimed.credential, issuerPublicKey, {
      algorithms: [ALG], issuer: ISSUER,
    });
    ensure(credential.protectedHeader.typ === "demo-visitor+jwt", "Wrong credential type");
    const c = credential.payload;
    ensure(c.type === TYPE && c.scope === SCOPE && c.cnf?.jwk?.kty === "AKP" && c.cnf.jwk.alg === ALG, "Not a demo visitor");
    const holderPublicKey = await importJWK(c.cnf.jwk, ALG);
    const proof = await jwtVerify(presentation, holderPublicKey, { algorithms: [ALG], audience: VERIFIER });
    ensure(proof.protectedHeader.typ === "demo-presentation+jwt", "Wrong presentation type");
    ensure(proof.payload.nonce === expected.nonce && pending.has(expected.nonce), "Wrong or used challenge");
    ensure(proof.payload.credential === claimed.credential, "Credential changed");
    pending.delete(expected.nonce);
    return { allowed: true, subject: c.sub, scope: SCOPE };
  };
  return { request, check };
}
