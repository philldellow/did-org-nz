import tls from "node:tls";
import { readFileSync, writeFileSync } from "node:fs";
const ca = readFileSync(process.env.CA_FILE || ".secrets/local/tls/ca.pem");
const results = [];
for (const port of (process.env.TLS_PORTS || "8780,8781,8782")
  .split(",")
  .map(Number))
  results.push(
    await new Promise((resolve, reject) => {
      const s = tls.connect(
        {
          host: "localhost",
          port,
          servername: "localhost",
          ca,
          minVersion: "TLSv1.3",
          ecdhCurve: "X25519MLKEM768",
        },
        () => {
          const r = {
            port,
            authorized: s.authorized,
            protocol: s.getProtocol(),
            cipher: s.getCipher(),
            keyExchange: s.getEphemeralKeyInfo(),
            certificate: {
              subject: s.getPeerCertificate().subject,
              issuer: s.getPeerCertificate().issuer,
              fingerprint256: s.getPeerCertificate().fingerprint256,
            },
            limitations: [
              "ECDSA P-384 classical certificate authentication",
              "Self-managed local CA; this measurement explicitly supplies the trusted public CA; OS/browser trust is separately tested",
              "Internal Docker HTTP legs have no TLS; network isolation only",
            ],
          };
          s.end();
          resolve(r);
        },
      );
      s.on("error", reject);
    }),
  );
const report = {
  measuredAt: new Date().toISOString(),
  node: process.version,
  openssl: process.versions.openssl,
  connections: results,
};
writeFileSync(
  process.env.TLS_EVIDENCE || "evidence/tls.json",
  JSON.stringify(report, null, 2),
);
console.log(JSON.stringify(report, null, 2));
