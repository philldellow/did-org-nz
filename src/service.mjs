import { config } from "./config.mjs";
const c = config(),
  role = process.argv[2];
let service;
if (role === "issuer") service = (await import("./issuer.mjs")).startIssuer(c);
else if (role === "wallet")
  service = (await import("./wallet-server.mjs")).startWallet(c);
else if (role === "verifier")
  service = await (await import("./verifier.mjs")).startVerifier(c);
else throw new Error("Unknown service");
process.on("SIGTERM", () =>
  service.server.close(() => {
    service.db?.close();
    process.exit(0);
  }),
);
