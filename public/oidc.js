import {$,api,details,notice,busy} from './common.js';
const base=location.pathname.replace(/\/$/,''),uid=base.split('/').at(-1);
let request,pollTimer,countdownTimer,visitor=false,renewals=0;
const stop=()=>{clearInterval(pollTimer);clearInterval(countdownTimer);};
const go=async(action,body={})=>{const result=await api(base+'/'+action,{method:'POST',body});location.assign(result.redirect);};
const SCOPES={openid:'A stable identifier for you at did.org.nz',profile:'Your display name and how your identity was approved',offline_access:'Continued access without asking you each time, until you or the operator revoke it'};
async function poll(){
  if(!request||request.completed)return;const current=request;
  try{
    const state=await api('/api/presentation/'+encodeURIComponent(current.id));
    if(request!==current)return;
    if(state.done){current.completed=true;stop();$('qr').hidden=true;$('qr-countdown').textContent='';$('poll-state').textContent='Your phone now shows a 6-digit code.';$('code-card').hidden=false;$('code').value='';$('code').focus();}
    else if(Date.now()>=current.expiresAt*1000){stop();$('qr').hidden=true;$('qr-countdown').textContent='';
      // A demo visitor is never left looking at a dead code: a fresh one replaces it, for about ten minutes.
      if(visitor&&renewals<5){renewals++;$('begin').click();}
      else $('poll-state').textContent=visitor?'This page waited too long. Choose Create new QR when you are ready.':'This QR expired. Create a new one.';}
  }catch(e){if(request!==current)return;stop();$('qr').hidden=true;notice(e.message,true);}
}
$('begin').addEventListener('click',()=>busy($('begin'),async()=>{
  stop();request=null;notice('');$('code-card').hidden=true;
  request=await api('/api/presentation',{method:'POST',body:{interaction:uid}});
  $('qr').src=request.qr;$('qr').hidden=false;$('wallet-request').href=request.walletUrl;$('same-device').hidden=false;$('begin').textContent='Create new QR';
  $('poll-state').textContent=visitor?'Waiting for your phone. This page moves on by itself.':'Waiting for you to review and share on your phone…';
  const update=()=>{const left=Math.ceil(request.expiresAt-Date.now()/1000);$('qr-countdown').textContent=left>0?`Scan and confirm within ${left} seconds`:'';};
  update();countdownTimer=setInterval(update,1000);pollTimer=setInterval(poll,1500);
}));
$('code-form').addEventListener('submit',e=>{e.preventDefault();busy($('code-submit'),async()=>{notice('');
  const code=$('code').value.replace(/[^0-9]/g,'');if(code.length!==6){notice('Enter the 6 digits shown on your phone.',true);return;}
  try{await go('login',{code});}catch(err){$('code').value='';if(err.errorCode!=='confirmation_wrong'){$('code-card').hidden=true;$('poll-state').textContent='Create a new QR to try again.';}throw err;}});});
$('allow').addEventListener('click',()=>busy($('allow'),()=>go('consent',{allow:true})));
$('cancel').addEventListener('click',()=>busy($('cancel'),()=>go('cancel')));
try{
  const d=await api(base+'/details');
  $('app-card').hidden=false;$('cancel-card').hidden=false;
  details($('app-details'),[['Name',d.application],['Token protection',d.tokenAlgorithm==='ML-DSA-87'?'Post-quantum (ML-DSA-87)':'Classical compatibility ('+d.tokenAlgorithm+')']]);
  $('compat-warning').hidden=d.tokenAlgorithm==='ML-DSA-87';
  visitor=d.credential==='visitor';
  if(d.prompt==='login'){$('title').textContent=(visitor?'Unlock: ':'Sign in to ')+d.application;$('login-card').hidden=false;
    if(visitor){$('qr-heading').textContent='Scan this with the wallet on your phone';$('qr-help').hidden=true;$('visitor-help').hidden=false;
      try{const c=await api('/api/config');if(typeof c.issuer==='string'){$('visitor-start-link').href=c.issuer+'/try';$('visitor-start').hidden=false;}}catch{}
      $('begin').click();}}
  // A demo visitor already agreed on the phone, where the wallet showed exactly what is shared (a
  // made-up name and the demo statement). A second Allow here only added a step, so it is taken as given.
  else if(d.prompt==='consent'&&visitor){$('title').textContent='Opening '+d.application+'…';$('app-card').hidden=true;$('cancel-card').hidden=true;$('consent-card').dataset.auto='1';
    try{await go('consent',{allow:true});}catch(err){$('title').textContent='Allow '+d.application+'?';$('consent-card').hidden=false;$('cancel-card').hidden=false;notice(err.message,true);}}
  else if(d.prompt==='consent'){$('title').textContent='Allow '+d.application+'?';for(const scope of d.scopes){const li=document.createElement('li');li.textContent=SCOPES[scope]||scope;$('shared').append(li);}$('consent-card').hidden=false;}
  else notice('This sign-in step is not supported.',true);
  $('title').focus();
}catch(e){$('title').textContent='Sign-in unavailable';notice(e.message,true);}
