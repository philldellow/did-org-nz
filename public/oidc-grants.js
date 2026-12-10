import {$,api,notice,busy} from './common.js';
const SCOPES={openid:'knows it is you',profile:'your display name and how your identity was approved',offline_access:'continued access without asking each time'};
const when=s=>s?new Date(s*1000).toLocaleString():'';
async function load(){
  for(const id of ['signed-out','none','list-card','end-card'])$(id).hidden=true;
  const d=await api('/grants/list');
  if(!d.signedIn){$('signed-out').hidden=false;return;}
  $('end-card').hidden=false;
  if(!d.applications.length){$('none').hidden=false;return;}
  const list=$('list');list.replaceChildren();
  for(const a of d.applications){
    const row=document.createElement('div');row.className='card';
    const name=document.createElement('h2');name.textContent=a.application;row.append(name);
    const what=document.createElement('p');what.textContent='Allowed: '+a.scopes.map(s=>SCOPES[s]||s).join('; ')+'.';row.append(what);
    const until=document.createElement('p');until.textContent='Allowed '+when(a.granted)+(a.expires?'; ends by itself '+when(a.expires):'')+'.';row.append(until);
    const actions=document.createElement('div');actions.className='actions';
    const button=document.createElement('button');button.textContent='Withdraw access';
    button.addEventListener('click',()=>busy(button,async()=>{await api('/grants/revoke',{method:'POST',body:{grantId:a.grantId}});notice('Access withdrawn for '+a.application+'.');await load();}));
    actions.append(button);row.append(actions);list.append(row);
  }
  $('list-card').hidden=false;
}
try{await load();$('title').focus();}catch(e){notice(e.message,true);}
