import {
  generateKeyPair,
  exportJWK,
  importJWK,
  SignJWT,
  jwtVerify,
  calculateJwkThumbprint,
  compactVerify,
  CompactSign,
} from "jose";
import {
  randomBytes,
  createHash,
  scryptSync,
  timingSafeEqual,
} from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname } from "node:path";

export const ALG = "ML-DSA-87";
export const PROFILE = "pq-strict-v1";
export const now = () => Math.floor(Date.now() / 1000);
export const random = () => randomBytes(32).toString("base64url");
export const hash = (x) =>
  createHash("sha256")
    .update(
      typeof x === "string" || Buffer.isBuffer(x) || x instanceof Uint8Array
        ? x
        : JSON.stringify(x),
    )
    .digest("base64url");
export const publicOnly = (k) => {
  const { priv, d, seed, ...p } = k;
  if (
    p.kty !== "AKP" ||
    p.alg !== ALG ||
    typeof p.pub !== "string" ||
    Object.keys(p).some(
      (x) => !["kty", "alg", "pub", "kid", "use", "key_ops"].includes(x),
    )
  )
    throw new Error("Unsupported public key");
  return { kty: p.kty, alg: p.alg, pub: p.pub };
};
export const enrollmentKey = (key, profile) => {
  if (profile === PROFILE) return publicOnly(key);
  if (
    profile !== "wallet-interop-v1" ||
    key?.kty !== "EC" ||
    key.crv !== "P-256" ||
    key.alg !== "ES256" ||
    typeof key.x !== "string" ||
    typeof key.y !== "string" ||
    key.d ||
    Object.keys(key).some(
      (x) =>
        !["kty", "crv", "alg", "x", "y", "kid", "use", "key_ops"].includes(x),
    )
  )
    throw new Error("Unsupported compatibility holder key");
  return { kty: "EC", crv: "P-256", alg: "ES256", x: key.x, y: key.y };
};
export const thumbprint = async (k) => calculateJwkThumbprint(publicOnly(k));
export async function keypair() {
  const k = await generateKeyPair(ALG, { extractable: true });
  return {
    publicKey: await exportJWK(k.publicKey),
    privateKey: await exportJWK(k.privateKey),
  };
}
export async function loadKey(path) {
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, JSON.stringify(await keypair()), {
      mode: 0o600,
      flag: "wx",
    });
  }
  return JSON.parse(readFileSync(path, "utf8"));
}
export async function sign(
  payload,
  key,
  { typ = "JWT", kid, jwk = false } = {},
) {
  const pub = publicOnly(key);
  return new SignJWT(payload)
    .setProtectedHeader({
      alg: ALG,
      typ,
      ...(kid ? { kid } : {}),
      ...(jwk ? { jwk: pub } : {}),
    })
    .sign(await importJWK(key, ALG));
}
export async function verify(
  token,
  key,
  { typ = "JWT", audience, issuer, maxTokenAge, clockTolerance = 0 } = {},
) {
  if (typeof token !== "string" || token.length > 100000)
    throw new Error("Invalid signed object");
  const r = await jwtVerify(token, await importJWK(publicOnly(key), ALG), {
    algorithms: [ALG],
    typ,
    ...(audience ? { audience } : {}),
    ...(issuer ? { issuer } : {}),
    ...(maxTokenAge ? { maxTokenAge } : {}),
    clockTolerance,
  });
  if (r.protectedHeader.crit) throw new Error("Unsupported critical header");
  return r.payload;
}
export const passwordHash = (password, salt = random()) => {
  if (
    typeof password !== "string" ||
    password.length < 12 ||
    password.length > 512
  )
    throw new Error("Password must contain 12–512 characters");
  return {
    salt,
    hash: scryptSync(password, salt, 64, {
      N: 32768,
      r: 8,
      p: 1,
      maxmem: 64 * 1024 * 1024,
    }).toString("hex"),
  };
};
export function passwordValid(password, record) {
  try {
    return timingSafeEqual(
      Buffer.from(passwordHash(password, record.salt).hash, "hex"),
      Buffer.from(record.hash, "hex"),
    );
  } catch {
    return false;
  }
}
