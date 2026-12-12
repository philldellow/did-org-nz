import { issueVisitor, makeVerifier, newKeyPair, presentVisitor } from "./flow.mjs";

const issuer = await newKeyPair();
const holder = await newKeyPair();
const verifier = makeVerifier(issuer.publicKey);
const credential = await issueVisitor(issuer.privateKey, holder.publicKey);
const request = verifier.request();
const presentation = await presentVisitor(holder.privateKey, credential, request);
const grant = await verifier.check(presentation, request);
console.log("Protected page:", grant.allowed ? "opened for a demo visitor" : "closed");
try {
  await verifier.check(presentation, request);
  throw new Error("Replay was accepted");
} catch (error) {
  if (error.message === "Replay was accepted") throw error;
  console.log("Second use:", error.message);
}
