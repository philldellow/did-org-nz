import test from "node:test";
import assert from "node:assert/strict";
import { issueVisitor, makeVerifier, newKeyPair, presentVisitor } from "./flow.mjs";

test("visitor proof opens only one requested demo access", async () => {
  const issuer = await newKeyPair();
  const holder = await newKeyPair();
  const verifier = makeVerifier(issuer.publicKey);
  const credential = await issueVisitor(issuer.privateKey, holder.publicKey);
  const request = verifier.request();
  const proof = await presentVisitor(holder.privateKey, credential, request);
  assert.equal((await verifier.check(proof, request)).allowed, true);
  await assert.rejects(verifier.check(proof, request), /Unknown request/);
});

test("another key, audience, or issuer cannot open the page", async () => {
  const issuer = await newKeyPair();
  const otherIssuer = await newKeyPair();
  const holder = await newKeyPair();
  const otherHolder = await newKeyPair();
  const verifier = makeVerifier(issuer.publicKey);
  const credential = await issueVisitor(issuer.privateKey, holder.publicKey);
  const request = verifier.request();
  await assert.rejects(verifier.check(await presentVisitor(otherHolder.privateKey, credential, request), request));
  await assert.rejects(verifier.check(await presentVisitor(holder.privateKey, await issueVisitor(otherIssuer.privateKey, holder.publicKey), request), request));
  await assert.rejects(presentVisitor(holder.privateKey, credential, { ...request, audience: "https://wrong.invalid" }), /Invalid request/);
});

test("expired visitor token and wrong challenge stay closed", async () => {
  const issuer = await newKeyPair();
  const holder = await newKeyPair();
  const verifier = makeVerifier(issuer.publicKey);
  const old = Math.floor(Date.now() / 1000) - 400;
  const expiredCredential = await issueVisitor(issuer.privateKey, holder.publicKey, old);
  const request = verifier.request();
  await assert.rejects(verifier.check(await presentVisitor(holder.privateKey, expiredCredential, request), request));
  const current = await issueVisitor(issuer.privateKey, holder.publicKey);
  const anotherRequest = verifier.request();
  await assert.rejects(verifier.check(await presentVisitor(holder.privateKey, current, request), anotherRequest), /Wrong or used challenge/);
});
