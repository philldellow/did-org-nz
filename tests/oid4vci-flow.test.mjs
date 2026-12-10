import test from 'node:test';
import assert from 'node:assert/strict';
import {once} from 'node:events';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve,sep} from 'node:path';
import {createPrivateKey} from 'node:crypto';
import {decodeJwt,calculateJwkThumbprint} from 'jose';
import {SignJWT as BrowserSignJWT,importJWK as browserImportJWK} from '../public/jose.js';
import {setup} from '../src/setup.mjs';
import {startIssuer} from '../src/issuer.mjs';
import {keypair,PROFILE,sign,hash,now,random} from '../src/crypto.mjs';
import {createProtocol,nativeCallbacks,jwkSigner,verifyIssuanceProof,classifyProofFailure} from '../src/protocol.mjs';

test('final OpenID4VCI maintained client performs code/token/nonce/PQ proof/credential and rejects expired or replayed endpoint nonces',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'did-final-oid4vci-'));
 const c={data:join(directory,'data'),secrets:join(directory,'secrets'),issuer:'https://issuer.test',wallet:'https://wallet.test',rp:'https://rp.test',issuerPort:0,host:'127.0.0.1',demo:true,cookieSecure:false};
 const deployment=await setup(c),issuer=startIssuer(c);
 await once(issuer.server,'listening');
 const base='http://127.0.0.1:'+issuer.server.address().port;
 t.after(async()=>{await new Promise(done=>issuer.server.close(done));issuer.db.close();const target=resolve(directory);assert(target.startsWith(resolve(tmpdir())+sep));rmSync(target,{recursive:true,force:true});});
 const call=async(path,body,auth={})=>{
  const r=await fetch(base+path,{method:body===undefined?'GET':'POST',headers:{'content-type':'application/json',...auth},...(body===undefined?{}:{body:JSON.stringify(body)})});
  return {status:r.status,body:await r.json(),cookie:r.headers.get('set-cookie')?.split(';')[0]};
 };
 const account=await call('/api/register',{email:'synthetic-'+crypto.randomUUID()+'@example.test',password:random(),displayName:'Synthetic final-protocol holder'});
 assert.equal(account.status,200);const auth={cookie:account.cookie,'x-csrf-token':account.body.csrf};
 const holder=await keypair(),requests=[];
 // Controlled test transport: the exact configured public origin maps to this real loopback HTTP server.
 // No protocol responses are mocked. This is protocol coverage, not TLS evidence.
 const mappedFetch=async(input,options)=>{
  const url=new URL(String(input));
  assert.equal(url.origin,c.issuer,'library may only call the explicitly configured issuer');
  assert(['/.well-known/openid-credential-issuer','/.well-known/oauth-authorization-server','/.well-known/openid-configuration','/token','/nonce','/credential'].includes(url.pathname),'unexpected remote request');
  requests.push({path:url.pathname,method:options?.method||'GET'});
  return fetch(base+url.pathname+url.search,{...options,redirect:'error',signal:AbortSignal.timeout(5000)});
 };
 const {client}=createProtocol(nativeCallbacks({privateKey:createPrivateKey({key:holder.privateKey,format:'jwk'}),publicJwk:holder.publicKey,fetch:mappedFetch}));
 const issuerMetadata=await client.resolveIssuerMetadata(c.issuer);
 assert.equal(issuerMetadata.originalDraftVersion,'V1');
 assert.equal(issuerMetadata.credentialIssuer.nonce_endpoint,c.issuer+'/nonce');
 const credentialConfigurationId='approved-human-pq';
 const enrollmentAndGrant=async()=>{
  const e=await call('/api/enroll',{kind:'human',profile:PROFILE,publicKey:holder.publicKey,claims:{displayName:'Synthetic final-protocol holder'}},auth);
  assert.equal(e.status,201);
  const operation=await issuer.prepare({id:e.body.id,action:'approve',validitySeconds:3600});
  await issuer.apply(await sign(operation,deployment.operator.privateKey,{typ:'operator-approval+jwt'}));
  const offered=await call('/api/offer/'+e.body.id,{},auth);assert.equal(offered.status,200);
  const offerUri='openid-credential-offer://?credential_offer='+encodeURIComponent(JSON.stringify(offered.body.offer));
  const credentialOffer=await client.resolveCredentialOffer(offerUri);
  const grant=await client.retrievePreAuthorizedCodeAccessTokenFromOffer({credentialOffer,issuerMetadata});
  assert.equal(grant.accessTokenResponse.token_type,'Bearer');
  assert.equal(grant.accessTokenResponse.c_nonce,undefined,'final token response must use the advertised nonce endpoint');
  await assert.rejects(client.retrievePreAuthorizedCodeAccessTokenFromOffer({credentialOffer,issuerMetadata}),'pre-authorized code replay must fail');
  return {enrollment:e.body,accessToken:grant.accessTokenResponse.access_token};
 };
 const proofFor=async nonce=>(await client.createCredentialRequestJwtProof({signer:jwkSigner(holder.publicKey),nonce,issuerMetadata,credentialConfigurationId})).jwt;
 const browserKey=await browserImportJWK(holder.privateKey,'ML-DSA-87');
 const browserProofFor=async(nonce,offset=0)=>new BrowserSignJWT({iss:await calculateJwkThumbprint(holder.publicKey),aud:c.issuer,iat:now()+offset,nonce})
  .setProtectedHeader({alg:'ML-DSA-87',typ:'openid4vci-proof+jwt',jwk:holder.publicKey}).sign(browserKey);
 const retrieve=(grant,proof)=>client.retrieveCredentials({issuerMetadata,credentialConfigurationId,accessToken:grant.accessToken,proofs:{jwt:[proof]}});
 const first=await enrollmentAndGrant();
 const {c_nonce:firstNonce}=await client.requestNonce({issuerMetadata});
 assert.equal(typeof firstNonce,'string');
 const firstProof=await browserProofFor(firstNonce,5);
 const received=await retrieve(first,firstProof);
 assert.equal(received.credentialResponse.credentials.length,1);
 const credential=received.credentialResponse.credentials[0].credential;
 const claims=decodeJwt(credential);
 assert.equal(claims.credentialSubject.profile,PROFILE);assert.equal(claims.sub,first.enrollment.subject);
 assert.equal(issuer.db.get('nonce',hash(firstNonce)).used,true,'nonce endpoint nonce is atomically consumed');
 await assert.rejects(retrieve(first,firstProof),'used issuance grant must fail');
 const second=await enrollmentAndGrant();
 await assert.rejects(retrieve(second,firstProof),'a consumed nonce cannot be reused with a fresh approved issuance grant');
 const {c_nonce:futureNonce}=await client.requestNonce({issuerMetadata});
 const future=await call('/credential',{
  credential_configuration_id:credentialConfigurationId,
  proofs:{jwt:[await browserProofFor(futureNonce,120)]},
 },{authorization:'Bearer '+second.accessToken});
 assert.equal(future.status,403);
 assert.match(future.body.error,/clock_skew.*automatic date and time/);
 assert.equal(issuer.db.get('nonce',hash(futureNonce)).used,false);
 assert.equal(issuer.db.get('issuance',hash(second.accessToken)).used,false);
 const {c_nonce:expiredNonce}=await client.requestNonce({issuerMetadata});
 const record=issuer.db.get('nonce',hash(expiredNonce));issuer.db.put('nonce',hash(expiredNonce),{...record,exp:now()-1});
 await assert.rejects(retrieve(second,await browserProofFor(expiredNonce,5)),'an expired endpoint nonce must fail despite proof clock tolerance');
 await assert.rejects(retrieve(second,await proofFor(random())),'an unissued nonce must fail');
 const {c_nonce:secondNonce}=await client.requestNonce({issuerMetadata});
 const secondReceived=await retrieve(second,await proofFor(secondNonce));
 assert.equal(secondReceived.credentialResponse.credentials.length,1,'failed nonces must not consume a legitimate grant');
 assert(requests.some(x=>x.path==='/token'&&x.method==='POST'));
 assert(requests.filter(x=>x.path==='/nonce'&&x.method==='POST').length>=3);
 assert(requests.filter(x=>x.path==='/credential'&&x.method==='POST').length>=5);
});

test('proof failure classification exposes only bounded allowlisted names, claim paths and codes',()=>{
 const sentinel='JWT-NONCE-PRIVATE-CONTEXT-SENTINEL';
 const inner={name:'JoseValidationError',message:sentinel,issues:[
  {code:'not_yet_valid',path:['iat',sentinel],message:sentinel,context:{actual:sentinel,expected:sentinel}},
  {code:sentinel,path:['nonce']},
  {code:'claim_value_mismatch',path:[sentinel]},
 ]};
 const error={name:'Oauth2ServerErrorResponseError',message:sentinel,stack:sentinel,cause:inner,errorResponse:{error_description:sentinel},compact:sentinel};
 inner.cause=error;
 const classified=classifyProofFailure(error);
 assert.deepEqual(classified,{category:'clock_skew',causes:['Oauth2ServerErrorResponseError','JoseValidationError'],issues:[{code:'not_yet_valid',path:['iat']}]});
 assert.equal(JSON.stringify(classified).includes(sentinel),false);
 assert.deepEqual(classifyProofFailure({name:sentinel,message:sentinel}),{category:'invalid_proof',causes:['UnknownError'],issues:[]});
 assert.equal(classifyProofFailure(error,'bound_key_mismatch').category,'bound_key_mismatch');
 assert.equal(classifyProofFailure(error,'signature_invalid').category,'signature_invalid');
 const chain={name:'Error'};let current=chain;
 for(let i=0;i<10;i++){current.cause={name:'Error'};current=current.cause;}
 assert.equal(classifyProofFailure(chain).causes.length,4);
});

test('issuance proof rejects expired nonces and distinguishes bound key and native signature failures',async()=>{
 const holder=await keypair(),other=await keypair(),issuer='https://issuer.test',nonce=random();
 const key=await browserImportJWK(holder.privateKey,'ML-DSA-87');
 const jwt=await new BrowserSignJWT({iss:'synthetic-client',aud:issuer,iat:now()+5,nonce})
  .setProtectedHeader({alg:'ML-DSA-87',typ:'openid4vci-proof+jwt',jwk:holder.publicKey}).sign(key);
 const input={jwt,issuer,nonce,publicJwk:holder.publicKey,nonceExpiresAt:new Date(Date.now()+120000)};
 assert.equal((await verifyIssuanceProof(input)).payload.nonce,nonce);
 await assert.rejects(verifyIssuanceProof({...input,nonceExpiresAt:new Date(Date.now()-1000)}),e=>{
  assert.equal(e.status,403);assert.equal(e.proofFailure.category,'invalid_proof');assert(e.cause);return true;
 });
 await assert.rejects(verifyIssuanceProof({...input,publicJwk:other.publicKey}),e=>{
  assert.equal(e.status,403);assert.equal(e.proofFailure.category,'bound_key_mismatch');return true;
 });
 const parts=jwt.split('.'),signature=Buffer.from(parts[2],'base64url');signature[0]^=1;parts[2]=signature.toString('base64url');
 await assert.rejects(verifyIssuanceProof({...input,jwt:parts.join('.')}),e=>{
  assert.equal(e.status,403);assert.equal(e.proofFailure.category,'signature_invalid');return true;
 });
 const observed=[];
 const unsupported=nativeCallbacks({onVerificationFailure:reason=>{observed.push(reason);throw Error('observer must not affect verification');}});
 assert.deepEqual(await unsupported.verifyJws({alg:'not-an-algorithm'},{}),{verified:false});
 const mismatched=nativeCallbacks({resolveTrustedKey:async()=>({alg:'ES256'}),onVerificationFailure:reason=>observed.push(reason)});
 assert.deepEqual(await mismatched.verifyJws({alg:'ML-DSA-87'},{}),{verified:false});
 assert.deepEqual(observed,['unsupported_algorithm','key_alg_mismatch']);
});
