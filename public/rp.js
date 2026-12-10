import {$,api,getConfig,details,notice,timestamp,busy} from './common.js';
let config,request,pollTimer,countdownTimer;
function feedback(message,error=false){$('qr-feedback').hidden=false;notice(message,error,'qr-feedback');}
function stopTimers(){clearInterval(pollTimer);clearInterval(countdownTimer);}
function expire(){if(request?.completed)return;stopTimers();$('qr').hidden=true;$('qr-countdown').textContent='';$('poll-state').textContent='Request expired';$('qr-heading').textContent='Create a fresh QR';feedback('This QR has expired. Select Create new QR above, then scan it with your phone.',true);}
async function poll(){
  if(!request)return;
  const current=request;
  try{
    const state=await api('/api/presentation/'+encodeURIComponent(current.id));
    if(request?.id!==current.id||current.completed)return;
    if(state.done||state.status==='completed'){
      current.completed=true;
      stopTimers();$('qr').hidden=true;$('qr-countdown').textContent='';$('poll-state').textContent='Sign-in accepted';$('qr-heading').textContent="You're signed in";
      feedback('Your phone presentation was accepted. Opening the protected page…');$('protected-link').hidden=false;$('protected-link').focus();
      setTimeout(()=>{if(request?.id===current.id)location.assign('/protected');},600);
    }else if(Date.now()>=current.expiresAt*1000)expire();
  }catch(e){
    if(request?.id!==current.id||current.completed)return;
    if(Date.now()>=current.expiresAt*1000){expire();return;}
    stopTimers();feedback(e.message,true);$('poll-state').textContent='Could not check this request. Create a new QR to retry.';$('qr').hidden=true;
  }
}
$('begin').addEventListener('click',()=>busy($('begin'),async()=>{
  stopTimers();request=null;$('request-card').hidden=false;$('protected-link').hidden=true;$('qr').hidden=true;$('qr-countdown').textContent='';$('poll-state').textContent='';
  $('qr-heading').textContent='Creating your QR';feedback('Creating a sign-in request…');$('begin').textContent='Creating QR…';
  try{
    request=await api('/api/presentation',{method:'POST',body:{}});
    $('qr-heading').textContent='Scan with your phone';$('qr-feedback').hidden=true;$('request-details').replaceChildren();
    details($('request-details'),[['Service',config.rp],['Action','Sign in to the protected demonstration'],['Expires',timestamp(request.expiresAt)],['Request link',request.request_uri]]);
    $('wallet-request').href=request.walletUrl;$('qr').src=request.qr;$('qr').hidden=false;$('poll-state').textContent='Waiting for you to review and share on your phone…';
    const update=()=>{if(!request)return;const left=Math.ceil(request.expiresAt-Date.now()/1000);if(left<=0){clearInterval(countdownTimer);$('qr').hidden=true;$('qr-countdown').textContent='Checking final sign-in status…';poll();return;}$('qr-countdown').textContent=`Scan and confirm within ${left} seconds`;};
    update();countdownTimer=setInterval(update,1000);pollTimer=setInterval(poll,1500);$('request-card').scrollIntoView({block:'start',behavior:'smooth'});$('qr-heading').focus({preventScroll:true});notice('');await poll();
  }catch(e){feedback(e.message,true);throw e;}finally{$('begin').textContent='Create new QR';}
}));
$('copy-request').addEventListener('click',()=>busy($('copy-request'),async()=>{if(!request)throw new Error('Create a QR first');await navigator.clipboard.writeText(request.request_uri);feedback('Request link copied.');}));
try{config=await getConfig();}catch(e){notice(e.message,true);}
