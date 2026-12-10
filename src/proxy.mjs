import https from "node:https";
import http from "node:http";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { config } from "./config.mjs";
const c = config();
const opts = {
  key: readFileSync(join(c.secrets, "tls", "key.pem")),
  cert: readFileSync(join(c.secrets, "tls", "cert.pem")),
  minVersion: "TLSv1.3",
  ecdhCurve: "X25519MLKEM768:X25519:P-384",
};
const targets = [
  process.env.PROXY_ISSUER || "http://127.0.0.1:" + c.issuerPort,
  process.env.PROXY_WALLET || "http://127.0.0.1:" + c.walletPort,
  process.env.PROXY_RP || "http://127.0.0.1:" + c.rpPort,
];
const servers = [c.issuer, c.wallet, c.rp].map((origin, i) => {
  const u = new URL(origin),
    target = new URL(targets[i]);
  const s = https.createServer(opts, (req, res) => {
    if (req.headers.host !== u.host) {
      res.writeHead(421);
      res.end("Unconfigured host");
      return;
    }
    const upstream = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: req.url,
        method: req.method,
        headers: { ...req.headers, host: u.host, "x-forwarded-proto": "https" },
      },
      (r) => {
        res.writeHead(r.statusCode, {
          ...r.headers,
          "strict-transport-security": "max-age=86400",
        });
        r.pipe(res);
      },
    );
    upstream.setTimeout(15000, () => upstream.destroy());
    upstream.on("error", () => {
      if (!res.headersSent) res.writeHead(502);
      res.end("Service unavailable");
    });
    req.pipe(upstream);
  });
  s.requestTimeout = 20000;
  s.headersTimeout = 10000;
  s.listen(Number(u.port || 443), process.env.PROXY_BIND || "127.0.0.1");
  return s;
});
process.on("SIGTERM", () => {
  for (const s of servers) s.close();
});
