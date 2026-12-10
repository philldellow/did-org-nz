import { readFileSync, writeFileSync, lstatSync, renameSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { config } from "../src/config.mjs";
import { setup } from "../src/setup.mjs";
import { startIssuer } from "../src/issuer.mjs";
import { Store } from "../src/store.mjs";
import { ALG, PROFILE, now, random, passwordHash } from "../src/crypto.mjs";
import { VISITOR_ACTION, VISITOR_POLICY_FILE, VISITOR_SCOPE, VISITOR_TYPE, checkVisitorPolicy } from "../src/visitor.mjs";
import { loadOperatorContext, readProposal, readRegularBytes, signReviewedProposal, validateProposal } from "./operator-proposal.mjs";
const [action, ...args] = process.argv.slice(2),
  c = config();
const flags = {};
function newOutput(path) {
  try { lstatSync(path); } catch (error) { if (error.code === "ENOENT") return; throw error; }
  throw new Error("Output already exists; choose a new --out path");
}
try {
  const allowed = { init: [], bootstrap: ["email", "password-file", "name"], queue: [], prepare: ["id", "action", "out", "assurance", "validity"], review: ["in"], sign: ["in", "out", "confirm-digest"], apply: ["in"], "visitor-policy": ["out", "validity", "per-day", "total", "days", "assurance"], "visitor-policy-install": ["in"], "visitor-policy-remove": [], "visitor-policy-show": [] };
  if (!Object.hasOwn(allowed, action)) throw new Error("Commands: init, bootstrap, queue, prepare, review, sign, apply, visitor-policy, visitor-policy-install, visitor-policy-remove, visitor-policy-show. See README.md for flags.");
  for (let i = 0; i < args.length; i += 2) {
    if (!args[i].startsWith("--") || args[i + 1] === undefined || args[i + 1].startsWith("--")) throw new Error("Flags require --name value pairs");
    const name = args[i].slice(2);
    if (!allowed[action].includes(name) || Object.hasOwn(flags, name)) throw new Error("Unknown or duplicate flag: " + args[i]);
    flags[name] = args[i + 1];
  }
  if (action === "init") {
    await setup(c);
    console.log(
      "Deployment initialized. Operator signing key is local in " +
        join(c.secrets, "operator", "key.json") +
        ". Keep it separate from server mounts. No administrator account created.",
    );
  } else if (action === "bootstrap") {
    await setup(c);
    if (!flags.email || !flags["password-file"])
      throw new Error(
        "bootstrap --email owner@example.org --password-file <restricted file>",
      );
    const db = new Store(join(c.data, "issuer.sqlite"));
    if (db.list("account").some((x) => x.admin))
      throw new Error(
        "Administrator already bootstrapped; use operator recovery process",
      );
    const password = readFileSync(flags["password-file"], "utf8").trim();
    const a = {
      id: crypto.randomUUID(),
      email: flags.email.trim().toLowerCase(),
      displayName: flags.name || "Operator",
      password: passwordHash(password),
      admin: true,
    };
    db.put("account", a.id, a);
    db.audit("owner-bootstrap", a.id);
    db.close();
    console.log("Owner account bootstrapped. No setup endpoint exists.");
  } else if (action === "queue") {
    const db = new Store(join(c.data, "issuer.sqlite"));
    console.log(JSON.stringify(db.list("enrollment"), null, 2));
    db.close();
  } else if (action === "prepare") {
    if (!flags.id || !flags.action || !flags.out)
      throw new Error(
        "prepare --id <enrollment> --action approve|reject|revoke --out operation.json [--assurance text]",
      );
    newOutput(flags.out);
    const issuer = startIssuer({ ...c, noListen: true });
    const op = await issuer.prepare({
      id: flags.id,
      action: flags.action,
      assurance: flags.assurance,
      validitySeconds: flags.validity,
    });
    writeFileSync(flags.out, JSON.stringify(op, null, 2), { mode: 0o600, flag: "wx" });
    issuer.db.close();
    console.log(
      "Review the exact operation in " +
        flags.out +
      ". It expires in 120 seconds. Run review --in on this file, then sign with its exact --confirm-digest.",
    );
  } else if (action === "review") {
    if (!flags.in) throw new Error("review --in operation.json");
    const frozen = readProposal(flags.in), context = await loadOperatorContext(c);
    await validateProposal(frozen.operation, context);
    console.log(JSON.stringify({ operation: frozen.operation, reviewedFileSha512: frozen.reviewedFileSha512 }, null, 2));
  } else if (action === "sign") {
    if (!flags.in || !flags.out || !flags["confirm-digest"])
      throw new Error("sign --in operation.json --out approval.jws --confirm-digest <reviewed-file SHA-512>");
    newOutput(flags.out);
    const frozen = readProposal(flags.in), context = await loadOperatorContext(c);
    const approval = await signReviewedProposal(frozen, context, flags["confirm-digest"], () => JSON.parse(readRegularBytes(join(c.secrets, "operator", "key.json"), 32768)));
    writeFileSync(flags.out, approval, { mode: 0o600, flag: "wx" });
    console.log(JSON.stringify({ signed: true, reviewedFileSha512: frozen.reviewedFileSha512, action: frozen.operation.action, output: flags.out }));
  } else if (action === "apply") {
    if (!flags.in) throw new Error("apply --in approval.jws");
    const r = await fetch(c.issuer + "/api/admin/apply", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ approval: readFileSync(flags.in, "utf8") }),
    });
    console.log(JSON.stringify(await r.json(), null, 2));
    if (!r.ok) process.exitCode = 1;
  } else if (action === "visitor-policy") {
    // Proposes the standing policy under which demonstration visitor tokens are issued without a
    // per-request approval. Nothing takes effect until it is reviewed, signed and installed.
    if (!flags.out) throw new Error("visitor-policy --out proposal.json [--validity seconds] [--per-day n] [--total n] [--days n] [--assurance text]");
    newOutput(flags.out);
    const context = await loadOperatorContext(c), t = now();
    const proposal = {
      v: 1, operationVersion: 1, deploymentId: context.deploymentId, issuer: context.issuer, profile: PROFILE,
      action: VISITOR_ACTION, subject: context.issuer, algorithm: ALG, credentialType: VISITOR_TYPE, scopes: [VISITOR_SCOPE],
      assurance: flags.assurance || "Self-registered demonstration visitor. Nobody has vouched for this person; this token proves only control of one wallet key.",
      validitySeconds: Number(flags.validity || 86400), maxPerDay: Number(flags["per-day"] || 200), maxTotal: Number(flags.total || 2000),
      configurationDigest: context.configurationDigest, previousTrustVersion: context.currentTrust.version,
      nonce: random(), iat: t, exp: t + Number(flags.days || 30) * 86400,
    };
    await validateProposal(proposal, context);
    writeFileSync(flags.out, JSON.stringify(proposal, null, 2), { mode: 0o600, flag: "wx" });
    console.log("Review the exact policy in " + flags.out + " (review --in), then sign with its --confirm-digest within ten minutes and install the result with visitor-policy-install.");
  } else if (action === "visitor-policy-install") {
    if (!flags.in) throw new Error("visitor-policy-install --in policy.jws");
    const context = await loadOperatorContext(c);
    const token = readRegularBytes(flags.in, 20000).toString("utf8").trim();
    const policy = await checkVisitorPolicy(token, context.anchor, context);
    const target = join(c.data, VISITOR_POLICY_FILE);
    if (existsSync(target)) {
      let current;
      try { current = await checkVisitorPolicy(readRegularBytes(target, 20000).toString("utf8"), context.anchor, context); } catch { /* expired or foreign: replaceable */ }
      if (current && current.iat >= policy.iat) throw new Error("The installed visitor policy is the same or newer; nothing changed");
    }
    // The data directory is writable by the issuer service. A fresh random name opened
    // exclusively cannot be a link planted there to redirect this write somewhere else.
    const staged = target + "." + random() + ".next";
    writeFileSync(staged, token + "\n", { mode: 0o644, flag: "wx" });
    renameSync(staged, target);
    console.log(JSON.stringify({ installed: true, validitySeconds: policy.validitySeconds, maxPerDay: policy.maxPerDay, maxTotal: policy.maxTotal, expires: new Date(policy.exp * 1000).toISOString() }));
  } else if (action === "visitor-policy-remove") {
    // Withdrawing authority needs no signature. No new visitor tokens are issued, and the relying
    // party stops accepting the ones already out, because it accepts them only under a standing policy.
    rmSync(join(c.data, VISITOR_POLICY_FILE), { force: true });
    console.log(JSON.stringify({ removed: true }));
  } else if (action === "visitor-policy-show") {
    const target = join(c.data, VISITOR_POLICY_FILE);
    if (!existsSync(target)) console.log(JSON.stringify({ installed: false }));
    else {
      const context = await loadOperatorContext(c);
      console.log(JSON.stringify(await checkVisitorPolicy(readFileSync(target, "utf8"), context.anchor, context), null, 2));
    }
  } else
    throw new Error(
      "Commands: init, bootstrap, queue, prepare, review, sign, apply, visitor-policy, visitor-policy-install, visitor-policy-remove, visitor-policy-show. See README.md for flags.",
    );
} catch (e) {
  console.error(e.message);
  process.exitCode = 1;
}
