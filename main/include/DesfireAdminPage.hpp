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
<p class="muted">AES authentication of external cards. Experimental: optional verified MQTT events, no local lock command.</p>
<noscript><p>JavaScript is required to manage cards.</p></noscript>
<section class="panel" aria-live="polite">
<h2>Reader status</h2>
<p id="status">Loading…</p>
<p id="details" class="muted"></p>
<p id="memory" class="muted"></p>
<div id="pending" hidden>
<p id="countdown"></p>
<button id="cancel" type="button">Cancel enrollment</button>
</div>
<p id="error" class="message" role="alert"></p>
</section>
<section class="panel">
<h2>Encrypted credential vault</h2>
<p id="vaultStatus" class="muted"></p>
<p class="muted">AES-256-GCM protects persistent DESFire keys on flash. The random recovery key is never saved on the ESP. Home Assistant can automatically unlock the vault and enable secure MQTT after reboot over authenticated HTTPS. Manual unlock is the recovery option; HomeKey remains independent. Save the key and the latest encrypted backup separately. Physical firmware tampering and rollback are not prevented.</p>
<div id="vaultSecret" hidden>
<label for="vaultKey">256-bit recovery key (64 hex)</label>
<input id="vaultKey" type="password" maxlength="64" autocomplete="new-password" spellcheck="false">
<button id="generateVault" type="button">Generate random key</button>
<button id="showVault" type="button">Show / hide key</button>
<label class="check" id="savedWrap"><input id="savedRecovery" type="checkbox">I saved the random key safely offline.</label>
<label class="check" id="legacyWrap" hidden><input id="legacyRisk" type="checkbox">Migrate the previous registry. Old flash pages may retain plaintext keys; rotate them.</label>
<button id="createVault" type="button" class="primary">Create vault</button>
<button id="unlockVault" type="button" class="primary">Unlock vault</button>
<label for="restoreFile">Restore latest encrypted backup (.dfv)</label>
<input id="restoreFile" type="file" accept=".dfv,application/octet-stream">
<label class="check"><input id="restoreRisk" type="checkbox">I will review revoked cards and access policy; an old backup can restore revoked credentials.</label>
<button id="restoreVault" type="button">Restore backup (remains locked)</button>
</div>
<button id="lockVault" type="button">Lock vault</button>
<button id="downloadVault" type="button">Download encrypted backup</button>
<div id="reviewWrap" hidden>
<p class="muted">Restored backup: unlock, review the card list and revoke obsolete cards before resuming automatic access.</p>
<label class="check"><input id="reviewed" type="checkbox">I reviewed all restored credentials and revocations.</label>
<button id="reviewVault" type="button">Confirm review</button>
</div>
</section>
<section class="panel">
<h2>Home Assistant / MQTT</h2>
<p id="mqttStatus" class="muted">Loading…</p>
<p id="mqttTopic" class="muted"></p>
<p id="mqttReader" class="muted"></p>
<p class="muted">Requires MQTT TLS with a trusted CA, hostname validation, broker credentials, topic ACL and synchronized clock. Disabled at boot until automatic Home Assistant recovery or explicit administrator enable. Events are never retained or queued for reconnect. Schema 2 results must be redeemed once over authenticated HTTPS within 5 seconds; use the matching Home Assistant access package. MQTT alone must never open the door.</p>
<label class="check"><input id="acceptBrokerRisk" type="checkbox">I have secured the broker topic and configured the recipient to reject stale authentication events.</label>
<button id="enableMqtt" type="button" class="primary">Enable events until reboot</button>
<button id="disableMqtt" type="button">Disable events</button>
</section>
<section class="panel">
<h2>Registered cards <span id="count" class="muted"></span></h2>
<div id="cards" class="list"></div>
</section>
<section class="panel" id="provisionPanel" hidden>
<h2>Prepare a new card on this reader</h2>
<p class="muted">Experimental, PN532 only. Dedicated blank DESFire EV2/EV3 with factory DES master key and stable UID. Do this on a trusted bench, not in public: factory-key radio traffic can reveal new keys to a nearby eavesdropper. No formatting or automatic retry.</p>
<div id="inspectForm">
<label for="provisionName">Cardholder name</label>
<input id="provisionName" maxlength="40" autocomplete="off">
<label class="check"><input id="ownedBlank" type="checkbox">This is my unused card with no other purpose.</label>
<button id="inspectCard" class="primary" type="button">Inspect card (no writes)</button>
</div>
<div id="provisionConfirm" hidden>
<p id="provisionTarget"></p>
<p>Remove the inspected card. Generate and save the three random AES keys before confirming. The recovery file contains secret keys in plaintext: keep it in a password manager or encrypted storage, not a shared folder.</p>
<button id="saveCardKeys" type="button">Generate &amp; download private recovery file</button>
<label class="check"><input id="savedCardKeys" type="checkbox">I have securely saved the file and understand that an interrupted write may leave the card partially prepared.</label>
<button id="armCard" class="primary" type="button">Confirm one write attempt</button>
</div>
<p id="provisionHint" class="muted"></p>
</section>
<section class="panel" id="enrollPanel" hidden>
<h2>Enroll a prepared card</h2>
<p class="muted">Requires a pre-personalized DESFire AES application, a unique random 128-bit key and a stable 7-byte UID. Use this form for cards already prepared with an external reader or to recover a prepared card that was not registered.</p>
<form id="enroll" autocomplete="off">
<label for="label">Cardholder name</label>
<input id="label" maxlength="40" required autocomplete="off">
<div class="grid">
<div><label for="aid">Application ID (6 hex, on-wire order)</label><input id="aid" maxlength="6" pattern="[0-9a-fA-F]{6}" required autocomplete="off" spellcheck="false"></div>
<div><label for="keyNo">AES key number (0–13)</label><input id="keyNo" type="number" min="0" max="13" step="1" value="1" required></div>
</div>
<label for="key">Application AES-128 key (32 hex)</label>
<input id="key" type="password" maxlength="32" pattern="[0-9a-fA-F]{32}" autocomplete="new-password" spellcheck="false" required>
<label class="check"><input id="persistent" type="checkbox">Keep after restart (encrypted vault)</label>
<label id="risk" class="check" hidden><input id="acceptFlashRisk" type="checkbox">I have saved the vault recovery key. Older encrypted backups may contain revoked keys. Physical device tampering is not prevented.</label>
<button id="start" type="submit" class="primary">Start 60 s enrollment</button>
</form>
</section>
<p id="notice" role="status" class="message"></p>
</main>
<script>
'use strict';
const byId=id=>document.getElementById(id);
const headers={'X-Desfire-Admin':'1','Content-Type':'application/json'};
let state=null,busy=false,refreshing=false,generation=0,cardSecrets=null;
function clearCardSecrets(){if(cardSecrets){cardSecrets.piccKey='';cardSecrets.adminKey='';cardSecrets.accessKey='';cardSecrets=null}byId('savedCardKeys').checked=false}
function randomCardKey(){const data=crypto.getRandomValues(new Uint8Array(16));const value=Array.from(data,b=>b.toString(16).padStart(2,'0')).join('');data.fill(0);return value}

function text(id,value){byId(id).textContent=value}
function node(tag,value,cls){const n=document.createElement(tag);if(value!==undefined)n.textContent=value;if(cls)n.className=cls;return n}
function setButtons(){
  const validKey=/^[0-9a-fA-F]{64}$/.test(byId('vaultKey').value);
  const management=!!(state&&!busy&&state.rngReady&&!state.pendingSeconds);
  byId('createVault').disabled=!management||state.vaultExists||!validKey||!byId('savedRecovery').checked||(state.legacyPresent&&!byId('legacyRisk').checked);
  byId('unlockVault').disabled=!management||!state.vaultExists||state.vaultUnlocked||!validKey;
  byId('restoreVault').disabled=!management||state.vaultUnlocked||!validKey||!byId('restoreRisk').checked||!(byId('restoreFile').files||[]).length||(!state.vaultExists&&state.legacyPresent)||state.cards.length>0;
  byId('lockVault').disabled=busy||!state||!state.vaultUnlocked;
  byId('reviewVault').disabled=busy||!state||!state.vaultUnlocked||!state.reviewRequired||!byId('reviewed').checked;
  byId('downloadVault').disabled=busy||!state||!state.vaultExists;
  byId('generateVault').disabled=!management||state.vaultExists;
  byId('persistent').disabled=!state||!state.vaultUnlocked;
  if(byId('persistent').disabled)byId('persistent').checked=false;
  byId('start').disabled=busy||!state||!state.storageReady||!state.rngReady||!state.supportedReader||state.pendingSeconds>0||(byId('persistent').checked&&(!state.vaultUnlocked||!byId('acceptFlashRisk').checked));
  byId('cancel').disabled=busy||!state||!state.pendingSeconds;
  byId('enableMqtt').disabled=busy||!state||state.mqttEnabled||state.reviewRequired||!state.mqttReady||!state.storageReady||!state.rngReady||!state.supportedReader||!byId('acceptBrokerRisk').checked;
  byId('disableMqtt').disabled=busy||!state||!state.mqttEnabled;
  byId('risk').hidden=!byId('persistent').checked;
  byId('inspectCard').disabled=!(management&&state.vaultUnlocked&&state.storageReady&&state.supportedReader&&!state.reviewRequired&&state.cards.length<16&&byId('ownedBlank').checked&&byId('provisionName').value.trim());
  byId('saveCardKeys').disabled=busy||!state||state.provisionPhase!==2;
  byId('armCard').disabled=busy||!state||state.provisionPhase!==2||!cardSecrets||cardSecrets.session!==state.provisionId||!byId('savedCardKeys').checked;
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
  const phase=state?.provisionPhase||0;
  if(cardSecrets&&(!state||phase!==2||cardSecrets.session!==state.provisionId))clearCardSecrets();
  byId('provisionPanel').hidden=!(state&&state.supportedReader&&((state.storageReady&&state.rngReady&&state.vaultUnlocked&&!state.reviewRequired&&!state.pendingSeconds)||phase));
  byId('inspectForm').hidden=phase!==0;
  byId('provisionConfirm').hidden=phase!==2;
  text('provisionTarget',phase===2?state.provisionLabel+' · UID '+state.provisionUid:'');
  text('provisionHint',phase===1?'Approach the new card and then remove it.':phase===2?'Save the recovery file before continuing.':phase===3?'Present exactly the inspected card. Keep it still until the result is shown.':'The card is registered only after final AES verification.');
  byId('vaultSecret').hidden=!(state&&!state.vaultUnlocked);
  byId('reviewWrap').hidden=!(state&&state.reviewRequired);
  byId('legacyWrap').hidden=!(state&&state.legacyPresent&&!state.vaultExists);
  byId('savedWrap').hidden=!(state&&!state.vaultExists);
  byId('createVault').hidden=!(state&&!state.vaultExists);
  byId('unlockVault').hidden=!(state&&state.vaultExists&&!state.vaultUnlocked);
  byId('generateVault').hidden=!(state&&!state.vaultExists);
  if(!state||state.vaultUnlocked){byId('vaultKey').value='';byId('vaultKey').type='password'}
  text('vaultStatus',(!state?'Unavailable':state.vaultUnlocked?'Unlocked · encrypted at rest':state.vaultExists?'Locked · waiting for Home Assistant or recovery key':state.legacyPresent?'Legacy plaintext detected · migration required':'No vault · RAM-only credentials')+(state&&state.autoPaused?' · automatic recovery paused until reboot or manual MQTT enable':''));
  text('count',state?state.cards.length+'/16':'');
  if(!state){
    text('status','Card registry unavailable');
    text('details','');text('memory','');
    text('mqttStatus','Unavailable');text('mqttTopic','');text('mqttReader','');
    cards.append(node('p','No registry data available.','muted'));
    byId('key').value='';
    setButtons();
    return;
  }
  text('status',state.otaInProgress?'OTA in progress · DESFire paused':state.status);
  text('mqttStatus',(state.mqttEnabled?'Enabled for this boot':'Disabled')+' · '+(state.mqttReady?'Secure connection ready':(!state.mqttVerifiedTransport?'Verified TLS and valid broker credentials required':!state.mqttConnected?'Broker disconnected':!state.clockReady?'Clock not synchronized':'Invalid or conflicting topic')));
  text('mqttTopic',state.mqttTopic?'Topic: '+state.mqttTopic:'No valid topic');
  text('mqttReader',state.mqttReaderId?'Reader ID: '+state.mqttReaderId+' · Event schema: '+state.eventSchema:'Reader ID unavailable');
  text('details','Storage: '+(state.storageReady?'ready':'unavailable')+' · Secure RNG: '+(state.rngReady?'ready':'unavailable')+' · '+(state.supportedReader?'PN532':'Unsupported reader'));
  const kib=n=>Number.isFinite(n)?Math.round(n/1024)+' KiB':'—';
  text('memory','Heap: '+kib(state.heapFree)+' free · '+kib(state.heapMinimum)+' minimum · '+kib(state.heapLargestInternal)+' largest internal block');
  text('countdown',phase===1?'Inspect a blank card within '+state.pendingSeconds+' s.':phase===2?'Confirm within '+state.pendingSeconds+' s; no writes yet.':phase===3?'Write window: '+state.pendingSeconds+' s. One attempt only.':'Present the prepared card within '+state.pendingSeconds+' s. One authentication attempt; remove it afterward.');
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
  finally{for(const key of ['key','backup','piccKey','adminKey','accessKey'])if(key in payload)payload[key]='';busy=false;setButtons();await refresh()}
}
function recoveryKey(){const value=byId('vaultKey').value;byId('vaultKey').value='';byId('vaultKey').type='password';return value}
for(const id of ['vaultKey','savedRecovery','legacyRisk','restoreRisk','restoreFile','reviewed']){
  byId(id).addEventListener(id==='vaultKey'?'input':'change',setButtons);
}
byId('generateVault').addEventListener('click',()=>{
  if(byId('generateVault').disabled||location.protocol!=='https:')return;
  const bytes=crypto.getRandomValues(new Uint8Array(32));
  byId('vaultKey').value=Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
  bytes.fill(0);byId('vaultKey').type='text';byId('savedRecovery').checked=false;setButtons();
});
byId('showVault').addEventListener('click',()=>{byId('vaultKey').type=byId('vaultKey').type==='password'?'text':'password'});
byId('createVault').addEventListener('click',()=>{if(!byId('createVault').disabled)mutate({action:'vault_create',key:recoveryKey(),savedRecoveryKey:true,acceptLegacyRisk:byId('legacyRisk').checked})});
byId('unlockVault').addEventListener('click',()=>{if(!byId('unlockVault').disabled)mutate({action:'vault_unlock',key:recoveryKey()})});
byId('reviewVault').addEventListener('click',()=>{if(!byId('reviewVault').disabled){byId('reviewed').checked=false;mutate({action:'vault_review',reviewed:true})}});
byId('lockVault').addEventListener('click',()=>{if(!byId('lockVault').disabled&&confirm('Lock vault and lose volatile credentials until unlocked?'))mutate({action:'vault_lock'})});
byId('restoreVault').addEventListener('click',async()=>{
  if(byId('restoreVault').disabled)return;
  const file=byId('restoreFile').files[0];
  if(!file||file.size<34||file.size>2080){text('notice','Invalid backup file size.');return}
  if(!confirm('Restore the latest backup? This may restore previously revoked cards.'))return;
  const key=recoveryKey();
  try{
    const bytes=new Uint8Array(await file.arrayBuffer());
    if(!state||state.vaultUnlocked||busy)return;
    const backup=Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
    byId('restoreFile').value='';await mutate({action:'vault_restore',key,backup,acceptRestoreRisk:true});
  }catch(e){text('notice','Unable to read backup.')}
});
byId('downloadVault').addEventListener('click',async()=>{
  if(byId('downloadVault').disabled||location.protocol!=='https:')return;
  try{
    const response=await fetch('/desfire/backup',{headers,cache:'no-store',credentials:'same-origin'});
    if(!response.ok)throw Error('Backup unavailable');
    const blob=await response.blob(),url=URL.createObjectURL(blob),link=document.createElement('a');
    link.href=url;link.download='desfire-vault.dfv';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(e){text('notice',e.message||'Backup unavailable')}
});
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
  if(!label||new TextEncoder().encode(label).length>40||!/^[0-9a-fA-F]{6}$/.test(aid)||!/^[0-9a-fA-F]{32}$/.test(key)||!Number.isInteger(keyNo)||keyNo<0||keyNo>13||(persistent&&(!state.vaultUnlocked||!acceptFlashRisk))){
    text('notice','Enter a valid name, AID, AES key number and 32 hexadecimal key digits.');return;
  }
  byId('key').value='';
  await mutate({action:'stage',label,aid,keyNo,key,persistent,acceptFlashRisk});
});
for(const id of ['provisionName','ownedBlank','savedCardKeys'])for(const event of ['input','change'])byId(id).addEventListener(event,setButtons);
byId('inspectCard').addEventListener('click',()=>{
  if(byId('inspectCard').disabled)return;
  const label=byId('provisionName').value.trim();
  if(new TextEncoder().encode(label).length>40){text('notice','Name is limited to 40 UTF-8 bytes.');return}
  clearCardSecrets();mutate({action:'provision_inspect',label,ownedBlankCard:true});
});
byId('saveCardKeys').addEventListener('click',()=>{
  if(byId('saveCardKeys').disabled)return;
  clearCardSecrets();
  try {
    const keys={session:state.provisionId,uid:state.provisionUid,piccKey:randomCardKey(),adminKey:randomCardKey(),accessKey:randomCardKey()};
    if(new Set([keys.piccKey,keys.adminKey,keys.accessKey]).size!==3)throw Error('Random key generation failed');
    const file={format:'homekey-desfire-recovery-v1',uid:keys.uid,label:state.provisionLabel,aid_on_wire:'014B48',keyNo:1,picc_admin:keys.piccKey,app_admin:keys.adminKey,access_key:keys.accessKey,phase:'keys_saved_before_mutation'};
    const blob=new Blob([JSON.stringify(file,null,2)],{type:'application/json'}),url=URL.createObjectURL(blob),link=document.createElement('a');
    link.href=url;link.download='desfire-recovery-'+keys.uid+'.json';link.click();URL.revokeObjectURL(url);
    cardSecrets=keys;text('notice','Check the private recovery file is safely saved before confirming.');
  }catch(e){clearCardSecrets();text('notice',e.message||'Unable to create recovery file.')}
  setButtons();
});
byId('armCard').addEventListener('click',async()=>{
  if(byId('armCard').disabled||!confirm('Write only the inspected blank card? The keys and card permissions will change permanently.'))return;
  const payload={action:'provision_confirm',...cardSecrets,savedCardRecovery:true,confirmWrite:true};
  clearCardSecrets();await mutate(payload);
});
window.addEventListener('pagehide',()=>{byId('key').value='';byId('vaultKey').value='';clearCardSecrets()});
refresh();
setInterval(refresh,2000);
</script>
</body>
</html>
)DESFIREHTML";
} // namespace desfire
