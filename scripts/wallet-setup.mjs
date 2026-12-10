// Public owner-provisioning QR: run locally and share through a trusted owner channel.
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {resolve,dirname} from 'node:path';
import QRCode from 'qrcode';
import {thumbprint,publicOnly} from '../src/crypto.mjs';
const args=process.argv.slice(2);
const flags=Object.fromEntries(args.filter((_,i)=>i%2===0).map((key,i)=>[key.replace(/^--/,''),args[i*2+1]]));
if(!flags.data || !flags.wallet || !flags.out)
  throw new Error('wallet-setup.mjs --data .state/public --wallet https://wallet.did.org.nz --out artifacts/phone-wallet-setup.png');
const deployment=JSON.parse(readFileSync(resolve(flags.data,'deployment.json')));
const anchor=JSON.parse(readFileSync(resolve(flags.data,'anchor.json')));
if(anchor.priv || anchor.d || anchor.privateKey || anchor.kty!=='AKP' || anchor.alg!=='ML-DSA-87')
  throw new Error('Supply the public owner anchor, never a private key');
if(!/^[0-9a-f]{8}-[0-9a-f-]{27}$/.test(deployment.id))throw new Error('Invalid deployment ID');
const url=new URL(flags.wallet);
if(url.protocol!=='https:' || url.username || url.password || url.search || url.hash || !['','/'].includes(url.pathname))
  throw new Error('Pass only the intended HTTPS wallet origin');
url.pathname='/wallet.html';
const fingerprint=await thumbprint(publicOnly(anchor));
url.hash=new URLSearchParams({setup:'1',deployment:deployment.id,fingerprint}).toString();
const out=resolve(flags.out);
if(!out.endsWith('.png'))throw new Error('QR output must be a .png file');
mkdirSync(dirname(out),{recursive:true});
await QRCode.toFile(out,url.href,{type:'png',errorCorrectionLevel:'M',width:640,margin:4});
writeFileSync(out+'.txt',url.href+'\n');
console.log(JSON.stringify({qr:out,url:url.href,fingerprint,contains:'Public owner fingerprint and deployment ID only; no private key, credential, session or approval',instruction:'Share this QR directly as the owner. It prefills setup; explicit confirmation/pinning is still required.'},null,2));
