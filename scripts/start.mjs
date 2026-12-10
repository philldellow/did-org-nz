import { fork } from "node:child_process";
import { config } from "../src/config.mjs";
import { setup } from "../src/setup.mjs";
const c = config();
await setup(c);
const children = ["issuer", "wallet", "verifier"].map((role) =>
  fork(new URL("../src/service.mjs", import.meta.url), [role], {
    env: process.env,
    stdio: "inherit",
  }),
);
if (process.env.NO_PROXY !== "1")
  children.push(
    fork(new URL("../src/proxy.mjs", import.meta.url), [], {
      env: process.env,
      stdio: "inherit",
    }),
  );
console.log(
  `did.org.nz ${c.demo ? "SYNTHETIC DEMO" : "owner deployment"}\nIssuer: ${c.issuer}\nHolder wallet: ${c.wallet}\nRelying party: ${c.rp}\nNative ML-DSA-87; deployment is not production certified.`,
);
for (const child of children)
  child.on("exit", (code) => {
    if (code) {
      console.error("Service failed with exit " + code);
      for (const other of children) other.kill();
      process.exitCode = code;
    }
  });
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => {
    for (const child of children) child.kill(signal);
  });
