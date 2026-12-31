#pragma once

// Kept in application flash (not LittleFS) so the original 128 KiB web
// partition and 4 MiB OTA partition table remain compatible.
namespace desfire {
inline constexpr char kAdminPage[] = R"DESFIREHTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DESFire NFC cards</title>
<style>
:root{color-scheme:light dark;--bg:#181923;--panel:#252733;--ink:#f4f4f5;--muted:#a9aab7;--line:#454754;--accent:#fa72bc;--bad:#ed6666}
@media(prefers-color-scheme:light){:root{--bg:#f4f4f6;--panel:#fff;--ink:#20202a;--muted:#686875;--line:#d5d5dd;--accent:#ac205f;--bad:#b12929}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
main{width:min(760px,100%);margin:auto;padding:20px}a{color:var(--accent)}h1{font-size:26px;margin:12px 0 2px}h2{font-size:18px;margin:0 0 12px}
p{margin:6px 0 12px}.muted{color:var(--muted);font-size:13px}.panel{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;margin:16px 0}
.list{display:grid;gap:8px}.card{display:flex;align-items:center;justify-content:space-between;gap:12px;border:1px solid var(--line);border-radius:9px;padding:12px;overflow-wrap:anywhere}
label{display:block;font-size:13px;margin:10px 0 4px}input:not([type=checkbox]){width:100%;padding:10px;border:1px solid var(--line);border-radius:7px;background:var(--bg);color:var(--ink);font:inherit}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.check{display:flex;align-items:flex-start;gap:8px}.check input{margin-top:5px}
button{border:1px solid var(--line);background:var(--panel);color:var(--ink);font:inherit;padding:9px 13px;border-radius:8px;cursor:pointer}button:disabled{opacity:.5;cursor:default}
.primary{background:var(--accent);border-color:var(--accent);color:var(--bg);font-weight:600}.danger{color:var(--bad);border-color:var(--bad)}.message{overflow-wrap:anywhere}
#risk{color:var(--bad)}[hidden]{display:none!important}@media(max-width:480px){main{padding:14px}.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<main>
<a href="/misc">← System Settings</a>
<h1>DESFire NFC cards</h1>
<p class="muted">AES verification of prepared cards. Experimental: optional verified MQTT events, no local lock command.</p>
<noscript><p>JavaScript is required to manage cards.</p></noscript>
<section class="panel" aria-live="polite">
<h2>Reader status</h2>
<p id="status">Loading…</p>
<p id="details" class="muted"></p>
<div id="pending" hidden>
<p id="countdown"></p>
<button id="cancel" type="button">Cancel enrollment</button>
</div>
<p id="error" class="message" role="alert"></p>
</section>
<section class="panel">
<h2>Home Assistant / MQTT</h2>
<p id="mqttStatus" class="muted">Loading…</p>
<p id="mqttTopic" class="muted"></p>
<p class="muted">Requires MQTT TLS with a trusted CA, hostname validation, broker credentials, topic ACL and synchronized clock. Disabled after every reboot or OTA. Events are never retained or queued for reconnect.</p>
<label class="check"><input id="acceptBrokerRisk" type="checkbox">I have secured the broker topic and configured the recipient to reject stale authentication events.</label>
<button id="enableMqtt" type="button" class="primary">Enable events until reboot</button>
<button id="disableMqtt" type="button">Disable events</button>
</section>
<section class="panel">
<h2>Registered cards <span id="count" class="muted"></span></h2>
<div id="cards" class="list"></div>
</section>
<section class="panel" id="enrollPanel" hidden>
<h2>Enroll a prepared card</h2>
<p class="muted">Requires a pre-personalized DESFire AES application, a unique random 128-bit key and a stable 7-byte UID. Blank cards are not personalized here.</p>
<form id="enroll" autocomplete="off">
<label for="label">Cardholder name</label>
<input id="label" maxlength="40" required autocomplete="off">
<div class="grid">
<div><label for="aid">Application ID (6 hex, on-wire order)</label><input id="aid" maxlength="6" pattern="[0-9a-fA-F]{6}" required autocomplete="off" spellcheck="false"></div>
<div><label for="keyNo">AES key number (0–13)</label><input id="keyNo" type="number" min="0" max="13" step="1" value="0" required></div>
</div>
<label for="key">Application AES-128 key (32 hex)</label>
<input id="key" type="password" maxlength="32" pattern="[0-9a-fA-F]{32}" autocomplete="new-password" spellcheck="false" required>
<label class="check"><input id="persistent" type="checkbox">Keep after restart (persistent NVS storage)</label>
<label id="risk" class="check" hidden><input id="acceptFlashRisk" type="checkbox">I understand that unencrypted flash can expose keys to physical attackers. Revocation does not guarantee erasure of old flash pages.</label>
<button id="start" type="submit" class="primary">Start 60 s enrollment</button>
</form>
</section>
<p id="notice" role="status" class="message"></p>
</main>
<script>
'use strict';
const byId=id=>document.getElementById(id);
const headers={'X-Desfire-Admin':'1','Content-Type':'application/json'};
let state=null,busy=false,refreshing=false,generation=0;
function text(id,value){byId(id).textContent=value}
function node(tag,value,cls){const n=document.createElement(tag);if(value!==undefined)n.textContent=value;if(cls)n.className=cls;return n}
function setButtons(){
  byId('start').disabled=busy||!state||!state.storageReady||!state.rngReady||!state.supportedReader||state.pendingSeconds>0||(byId('persistent').checked&&!byId('acceptFlashRisk').checked);
  byId('cancel').disabled=busy||!state||!state.pendingSeconds;
  byId('enableMqtt').disabled=busy||!state||state.mqttEnabled||!state.mqttReady||!state.storageReady||!state.rngReady||!state.supportedReader||!byId('acceptBrokerRisk').checked;
  byId('disableMqtt').disabled=busy||!state||!state.mqttEnabled;
  byId('risk').hidden=!byId('persistent').checked;
}
async function request(payload){
  if(location.protocol!=='https:')throw Error('Use HTTPS with web authentication enabled in Security. No credentials were sent.');
  const options={method:payload?'POST':'GET',headers,cache:'no-store',credentials:'same-origin'};
  if(payload)options.body=JSON.stringify(payload);
  const response=await fetch('/desfire/cards',options);
  if(response.status===401)throw Error('Administrator authentication required.');
  const result=await response.json();
  if(!response.ok||!result.success)throw Error(result.error||'DESFire request failed.');
  return result;
}
function render(){
  const cards=byId('cards');
  cards.replaceChildren();
  byId('enrollPanel').hidden=!(state&&state.storageReady&&state.rngReady&&state.supportedReader&&!state.pendingSeconds);
  byId('pending').hidden=!(state&&state.pendingSeconds>0);
  text('count',state?state.cards.length+'/16':'');
  if(!state){
    text('status','Card registry unavailable');
    text('details','');
    text('mqttStatus','Unavailable');text('mqttTopic','');
    cards.append(node('p','No registry data available.','muted'));
    byId('key').value='';
    setButtons();
    return;
  }
  text('status',state.status);
  text('mqttStatus',(state.mqttEnabled?'Enabled for this boot':'Disabled')+' · '+(state.mqttReady?'Secure connection ready':(!state.mqttVerifiedTransport?'Verified TLS and valid broker credentials required':!state.mqttConnected?'Broker disconnected':!state.clockReady?'Clock not synchronized':'Invalid or conflicting topic')));
  text('mqttTopic',state.mqttTopic?'Topic: '+state.mqttTopic:'No valid topic');
  text('details','Storage: '+(state.storageReady?'ready':'unavailable')+' · Secure RNG: '+(state.rngReady?'ready':'unavailable')+' · '+(state.supportedReader?'PN532':'Unsupported reader'));
  text('countdown','Present the prepared card within '+state.pendingSeconds+' s. One authentication attempt; remove it afterward.');
  if(!state.cards.length)cards.append(node('p','No cards registered.','muted'));
  for(const card of state.cards){
    const row=node('div',undefined,'card'), info=node('div');
    info.append(node('strong',card.label),node('div',card.uid,'muted'),node('div',(card.persistent?'Persistent':'Until reboot')+' · '+(card.revoked?'Revoked':'Verified'),'muted'));
    row.append(info);
    if(!card.revoked){
      const button=node('button','Revoke','danger');button.type='button';button.disabled=busy||!state.storageReady;
      button.addEventListener('click',()=>{if(confirm('Revoke this card?'))mutate({action:'revoke',uid:card.uid})});
      row.append(button);
    }
    cards.append(row);
  }
  setButtons();
}
async function refresh(){
  if(refreshing||busy)return;
  refreshing=true;const epoch=generation;
  try{
    const result=await request();
    if(epoch===generation){state=result.data;text('error','');render()}
  }catch(e){
    if(epoch===generation){state=null;text('error',e.message||'Unable to load cards.');render()}
  }finally{refreshing=false}
}
async function mutate(payload){
  if(busy)return;
  busy=true;++generation;setButtons();text('notice','');
  try{await request(payload);text('notice','Request accepted.')}
  catch(e){text('notice',e.message||'Request failed.')}
  finally{if('key' in payload)payload.key='';busy=false;setButtons();await refresh()}
}
byId('persistent').addEventListener('change',()=>{if(!byId('persistent').checked)byId('acceptFlashRisk').checked=false;setButtons()});
byId('acceptFlashRisk').addEventListener('change',setButtons);
byId('cancel').addEventListener('click',()=>mutate({action:'cancel'}));
byId('acceptBrokerRisk').addEventListener('change',setButtons);
byId('enableMqtt').addEventListener('click',()=>{if(!byId('enableMqtt').disabled)mutate({action:'mqtt',enabled:true,acceptBrokerRisk:true})});
byId('disableMqtt').addEventListener('click',()=>{if(!byId('disableMqtt').disabled){byId('acceptBrokerRisk').checked=false;mutate({action:'mqtt',enabled:false})}});
byId('enroll').addEventListener('submit',async e=>{
  e.preventDefault();
  if(busy||!state||!state.storageReady||!state.rngReady||!state.supportedReader||state.pendingSeconds)return;
  const label=byId('label').value.trim(),aid=byId('aid').value,keyNo=Number(byId('keyNo').value);
  const key=byId('key').value,persistent=byId('persistent').checked,acceptFlashRisk=byId('acceptFlashRisk').checked;
  if(!label||new TextEncoder().encode(label).length>40||!/^[0-9a-fA-F]{6}$/.test(aid)||!/^[0-9a-fA-F]{32}$/.test(key)||!Number.isInteger(keyNo)||keyNo<0||keyNo>13||(persistent&&!acceptFlashRisk)){
    text('notice','Enter a valid name, AID, AES key number and 32 hexadecimal key digits.');return;
  }
  byId('key').value='';
  await mutate({action:'stage',label,aid,keyNo,key,persistent,acceptFlashRisk});
});
window.addEventListener('pagehide',()=>{byId('key').value=''});
refresh();
setInterval(refresh,2000);
</script>
</body>
</html>
)DESFIREHTML";
} // namespace desfire
