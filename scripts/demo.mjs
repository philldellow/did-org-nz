/** Isolated synthetic browser demo; never bootstraps a real owner deployment. */
import {
  mkdirSync,
  readFileSync,
  writeFileSync,
  cpSync,
  existsSync,
} from "node:fs";
import { resolve, join } from "node:path";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { startWallet } from "../src/wallet-server.mjs";
import { startVerifier } from "../src/verifier.mjs";
import { Store } from "../src/store.mjs";
import { random, passwordHash, thumbprint } from "../src/crypto.mjs";
process.env.DATA_DIR = resolve(".state/demo");
process.env.SECRETS_DIR = resolve(".secrets/demo");
process.env.ISSUER_URL = "https://localhost:8880";
process.env.WALLET_URL = "https://localhost:8881";
process.env.RP_URL = "https://localhost:8882";
process.env.ISSUER_PORT = "18880";
process.env.WALLET_PORT = "18881";
process.env.RP_PORT = "18882";
process.env.ISSUER_INTERNAL_URL = "http://127.0.0.1:18880";
process.env.SYNTHETIC_DEMO = "1";
const { config } = await import("../src/config.mjs");
const c = config();
const keys = await setup(c);
mkdirSync(join(c.secrets, "tls"), { recursive: true });
for (const file of ["key.pem", "cert.pem", "ca.pem"])
  cpSync(resolve(".secrets/local/tls", file), join(c.secrets, "tls", file));
const db = new Store(join(c.data, "issuer.sqlite"));
if (!db.list("account").some((x) => x.admin)) {
  const password = "Synthetic-" + random();
  writeFileSync(join(c.secrets, "demo-password.txt"), password, {
    mode: 0o600,
  });
  const a = {
    id: crypto.randomUUID(),
    email: "operator@demo.invalid",
    displayName: "Synthetic Operator",
    password: passwordHash(password),
    admin: true,
  };
  db.put("account", a.id, a);
  db.audit("synthetic-bootstrap", a.id);
}
db.close();
writeFileSync(
  join(c.data, "anchor-fingerprint.txt"),
  await thumbprint(keys.operator.publicKey),
);
const services = [startIssuer(c), startWallet(c), startVerifier(c)];
await import("../src/proxy.mjs");
console.log(
  "ISOLATED SYNTHETIC DEMO: https://localhost:8880 / wallet8881 / relyingparty8882. Synthetic operator login: operator@demo.invalid; restricted password file .secrets/demo/demo-password.txt; public anchor .state/demo/anchor.json and fingerprint .state/demo/anchor-fingerprint.txt.",
);
process.on("SIGTERM", () => {
  for (const s of services) {
    s.server.close();
    s.db?.close();
  }
});
