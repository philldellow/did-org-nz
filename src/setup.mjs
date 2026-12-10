import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import {
  keypair,
  loadKey,
  random,
  sign,
  hash,
  now,
  ALG,
  PROFILE,
} from "./crypto.mjs";
import { Store } from "./store.mjs";
import { generateKeyPair, exportJWK } from "jose";
export async function setup(c) {
  for (const d of [
    c.data,
    c.secrets,
    join(c.secrets, "issuer"),
    join(c.secrets, "verifier"),
    join(c.secrets, "operator"),
  ])
    mkdirSync(d, { recursive: true });
  const path = join(c.data, "deployment.json");
  let d;
  if (existsSync(path)) d = JSON.parse(readFileSync(path));
  else {
    d = {
      id: crypto.randomUUID(),
      createdAt: new Date().toISOString(),
      issuer: c.issuer,
      wallet: c.wallet,
      rp: c.rp,
    };
    writeFileSync(path, JSON.stringify(d, null, 2), { mode: 0o600 });
  }
  if (d.issuer !== c.issuer || d.rp !== c.rp)
    throw new Error(
      "Origin change requires explicit migration; configuration differs from persisted deployment",
    );
  if (existsSync(join(c.data, "trust.jws")))
    for (const role of [
      "operator",
      "issuer",
      "verifier",
      "compatibility",
      "compatibility-verifier",
    ])
      if (!existsSync(join(c.secrets, role, "key.json")))
        throw new Error(
          "Missing established " +
            role +
            " key; explicit recovery required, refusing silent key replacement",
        );
  const operator = await loadKey(join(c.secrets, "operator", "key.json"));
  const issuer = await loadKey(join(c.secrets, "issuer", "key.json"));
  writeFileSync(
    join(c.data, "issuer-public.json"),
    JSON.stringify(issuer.publicKey),
  );
  const verifier = await loadKey(join(c.secrets, "verifier", "key.json"));
  writeFileSync(
    join(c.data, "verifier-public.json"),
    JSON.stringify(verifier.publicKey),
  );
  for (const role of ["compatibility", "compatibility-verifier"]) {
    const p = join(c.secrets, role, "key.json");
    if (!existsSync(p)) {
      const k = await generateKeyPair("ES256", { extractable: true });
      mkdirSync(join(c.secrets, role), { recursive: true });
      writeFileSync(
        p,
        JSON.stringify({
          publicKey: { ...(await exportJWK(k.publicKey)), alg: "ES256" },
          privateKey: { ...(await exportJWK(k.privateKey)), alg: "ES256" },
        }),
        { mode: 0o600, flag: "wx" },
      );
    }
    writeFileSync(
      join(c.data, role + "-public.json"),
      JSON.stringify(JSON.parse(readFileSync(p)).publicKey),
    );
  }
  const trustPath = join(c.data, "trust.jws");
  if (!existsSync(trustPath)) {
    const bundle = {
      iss: d.id,
      deploymentId: d.id,
      version: 1,
      iat: now(),
      exp: now() + 365 * 86400,
      issuer: c.issuer,
      profile: PROFILE,
      algorithms: [ALG],
      keys: [
        {
          id: c.issuer + "#issuer-1",
          publicKey: issuer.publicKey,
          purposes: ["credential", "status"],
          compromised: false,
        },
      ],
      verifier: { id: c.rp, publicKey: verifier.publicKey },
      policy: {
        credentialTypes: ["ApprovedPerson", "ApprovedMachine"],
        maxStatusAge: 60,
        grantLifetime: 300,
        transactionLifetime: 120,
      },
    };
    writeFileSync(
      trustPath,
      await sign(bundle, operator.privateKey, { typ: "trust-bundle+jwt" }),
    );
    writeFileSync(
      join(c.data, "anchor.json"),
      JSON.stringify(operator.publicKey),
    );
  }
  return { deployment: d, operator, issuer, verifier };
}
