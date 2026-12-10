import { resolve } from "node:path";
export function config(env = process.env) {
  const data = resolve(env.DATA_DIR || ".state/local");
  return {
    data,
    verifierData: resolve(
      env.VERIFIER_DATA_DIR || (env.DATA_DIR ? data : ".state/local-verifier"),
    ),
    secrets: resolve(env.SECRETS_DIR || ".secrets/local"),
    host: env.BIND_HOST || "127.0.0.1",
    issuer: env.ISSUER_URL || "https://localhost:8780",
    wallet: env.WALLET_URL || "https://localhost:8781",
    rp: env.RP_URL || "https://localhost:8782",
    issuerPort: Number(env.ISSUER_PORT || 18780),
    walletPort: Number(env.WALLET_PORT || 18781),
    rpPort: Number(env.RP_PORT || 18782),
    demo: env.SYNTHETIC_DEMO === "1",
    // Where the "try it" page sends people to unlock something with their visitor token.
    demoUnlockUrl: /^https:\/\/[^\s]+$/.test(env.DEMO_UNLOCK_URL || "") ? env.DEMO_UNLOCK_URL : undefined,
    // OpenID Connect provider on the relying party; needs provisioned keys (scripts/oidc.mjs init).
    oidc: env.OIDC_PROVIDER === "1",
    cookieSecure: (env.ISSUER_URL || "https:").startsWith("https:"),
    issuerInternal: env.ISSUER_INTERNAL_URL || "http://127.0.0.1:18780",
  };
}
