// Attended phone test: creates one ordinary short-lived RP request, never signs.
import { mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import QRCode from 'qrcode';

const label=process.argv[2];
if(!/^[a-z][a-z0-9-]{0,40}$/.test(label||''))throw Error('Use a short test label');
const state=resolve('.state/phone-attended-qr'),out=resolve('artifacts');
mkdirSync(state,{recursive:true});mkdirSync(out,{recursive:true});
const id=label+'-'+Date.now(),privatePath=join(state,id+'.json'),png=join(out,id+'.png');
if(existsSync(privatePath)||existsSync(png))throw Error('Unique output required');
const response=await fetch('https://verify.did.org.nz/api/presentation',{
  method:'POST',redirect:'error',headers:{'content-type':'application/json'},
  body:JSON.stringify({kind:'human',scope:'human:demo'}),signal:AbortSignal.timeout(12000),
});
if(response.status!==201)throw Error('Could not create test request: HTTP '+response.status);
const body=await response.json(),uri=new URL(body.request_uri),cookie=response.headers.get('set-cookie')?.split(';')[0];
if(uri.origin!=='https://verify.did.org.nz'||!/^\/request\/[A-Za-z0-9_-]{16,128}$/.test(uri.pathname)||uri.search||uri.hash||uri.username||uri.password||!cookie)throw Error('Unexpected request binding');
writeFileSync(privatePath,JSON.stringify({label,id:uri.pathname.split('/').at(-1),requestUri:uri.href,cookie,createdAtUtc:new Date().toISOString()}),{flag:'wx',mode:0o600});
await QRCode.toFile(png,uri.href,{type:'png',width:480,margin:3,errorCorrectionLevel:'M'});
console.log(JSON.stringify({label,requestId:uri.pathname.split('/').at(-1),png,privateSessionFile:privatePath,expiresWithinSeconds:120,credentialOrProofCreated:false}));
