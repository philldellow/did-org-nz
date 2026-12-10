import test from 'node:test';
import assert from 'node:assert/strict';
import {keypair,thumbprint} from '../src/crypto.mjs';
import {parseOwnerSetup,loadOwnerSetup} from '../public/trust-setup.js';

test('owner QR matches a separately delivered fingerprint before loading public trust; cannot choose a fetch URL',async()=>{
  const {publicKey,privateKey}=await keypair();
  const fingerprint=await thumbprint(publicKey);
  const c={issuer:'https://did.org.nz',deploymentId:crypto.randomUUID()};
  const hash='#'+new URLSearchParams({setup:'1',deployment:c.deploymentId,fingerprint});
  const setup=parseOwnerSetup(hash,c);
  let requested;
  const anchor=await loadOwnerSetup(setup,c,async(url,options)=>{
    requested=url;assert.equal(options.redirect,'error');assert.equal(options.credentials,'omit');assert.equal(options.cache,'no-store');
    return Response.json(publicKey);
  });
  assert.equal(requested,c.issuer+'/public/owner-anchor.json');
  assert.equal(await thumbprint(anchor),fingerprint);
  assert.deepEqual(Object.keys(anchor).sort(),['alg','kty','pub']);
  const other=await keypair();
  await assert.rejects(loadOwnerSetup(setup,c,async()=>Response.json(other.publicKey)),/does not match/);
  await assert.rejects(loadOwnerSetup(setup,c,async()=>Response.json(privateKey)),/private key material/);
  await assert.rejects(loadOwnerSetup(setup,c,async()=>new Response(' '.repeat(20001))),/too large/);
  await assert.rejects(loadOwnerSetup(setup,c,async()=>new Response('',{status:503})),/unavailable/);
  assert.throws(()=>parseOwnerSetup(hash+'&url=https://evil.example/key',c),/invalid/);
  assert.throws(()=>parseOwnerSetup(hash+'&fingerprint='+fingerprint,c),/invalid/);
  assert.throws(()=>parseOwnerSetup(hash,{...c,deploymentId:crypto.randomUUID()}),/different deployment/);
  assert.throws(()=>parseOwnerSetup(hash.replace('setup=1','setup=2'),c),/invalid/);
  assert.equal(parseOwnerSetup('#unrelated',c),null);
});
