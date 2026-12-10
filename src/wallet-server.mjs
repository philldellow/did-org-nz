import { readFileSync } from "node:fs";
import { join } from "node:path";
import { serve, reply, asset, fail } from "./http.mjs";
import { ALG, PROFILE } from "./crypto.mjs";
export function startWallet(c) {
  const server = serve(
    async (req, res, u) => {
      if (req.method !== "GET") throw fail(405, "Method not allowed");
      if (u.pathname === "/health")
        return reply(res, 200, { status: "ok", service: "wallet", version: "0.6.10" });
      if (u.pathname === "/api/config")
        return reply(res, 200, {
          issuer: c.issuer,
          wallet: c.wallet,
          rp: c.rp,
          deploymentId: JSON.parse(
            readFileSync(join(c.data, "deployment.json")),
          ).id,
          algorithm: ALG,
          profile: PROFILE,
          credentialConfigurationId: "approved-human-pq",
          syntheticDemo: c.demo,
          ...(c.demoUnlockUrl ? { demoUnlockUrl: c.demoUnlockUrl } : {}),
        });
      // Public statement letting Android open the native wallet for a camera-scanned sign-in QR.
      // It names the app and its installation certificate; it grants the app no authority here.
      if (u.pathname === "/llms.txt") return asset(res, "public", "/llms.txt");
      if (["/favicon.svg", "/favicon.ico"].includes(u.pathname)) return asset(res, "public", "/favicon.svg");
      if (u.pathname === "/.well-known/assetlinks.json")
        return asset(res, "public", "/assetlinks.json");
      // "/visitor" is the same wallet page at an address the native app does not claim, so a
      // demonstration QR always opens in the browser.
      if (u.pathname === "/" || u.pathname === "/wallet.html" || u.pathname === "/visitor")
        return asset(res, "public", "/wallet.html");
      if (
        [
          "/wallet.js",
          "/trust-setup.js",
          "/authority-core.js",
          "/common.js",
          "/jose.js",
          "/JOSE-LICENSE.txt",
          "/style.css",
          "/manifest.json",
        ].includes(u.pathname)
      )
        return asset(res, "public", u.pathname);
      throw fail(404, "Not found");
    },
    { port: c.walletPort, host: c.host, origins: [c.wallet, c.issuer, c.rp] },
  );
  return { server };
}
