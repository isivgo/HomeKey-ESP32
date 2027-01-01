import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';

const header=fs.readFileSync(new URL('../main/include/DesfireAdminPage.hpp',import.meta.url),'utf8');
const code=header.match(/<script>([\s\S]*?)<\/script>/)?.[1];
assert.ok(code,'embedded script exists');
assert.ok(header.includes('id="enrollPanel" hidden'));
assert.ok(!header.includes('<script src='));
assert.ok(!header.includes('localStorage') && !header.includes('sessionStorage'));
assert.ok(Buffer.byteLength(header)<28*1024,'admin page budget');

class Element {
  constructor(){this.textContent='';this.value='';this.checked=false;this.hidden=false;this.disabled=false;this.children=[];this.handlers={}}
  append(...items){this.children.push(...items)}
  replaceChildren(...items){this.children=items}
  addEventListener(event,handler){this.handlers[event]=handler}
  click(){this.clicked=true}
}
function setup(protocol){
  const elements=new Map([...header.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new Element()]));
  const requests=[], downloads=[];
  const data={otaInProgress:false,heapFree:128*1024,heapMinimum:64*1024,heapLargestInternal:32*1024,storageReady:true,rngReady:true,vaultExists:true,vaultUnlocked:true,legacyPresent:false,supportedReader:true,pendingSeconds:0,status:'Ready',mqttEnabled:false,mqttReady:true,mqttConnected:true,mqttVerifiedTransport:true,clockReady:true,mqttTopic:'ESP_test/desfire/auth',mqttReaderId:'test-reader',eventSchema:2,cards:[
    {uid:'04010203040506',label:'<b>Untrusted name</b>',persistent:false,revoked:false}
  ]};
  const context=vm.createContext({
    document:{getElementById(id){assert.ok(elements.has(id),id);return elements.get(id)},createElement(){return new Element()}},
    location:{protocol},window:{addEventListener(){}},TextEncoder,confirm:()=>true,crypto:webcrypto,Blob,URL:{createObjectURL(blob){downloads.push(blob);return "blob:test"},revokeObjectURL(){}},
    setInterval(){},
    fetch:async(url,options)=>{
      requests.push({url,options});
      return {ok:true,status:200,json:async()=>options.method==='GET'?{success:true,data}:{success:true}};
    }
  });
  vm.runInContext(code,context);
  return {elements,requests,data,context,downloads};
}
const drain=()=>new Promise(resolve=>setImmediate(resolve));

const insecure=setup('http:');
await drain();
assert.equal(insecure.requests.length,0,'never send secrets or API requests over HTTP');
assert.equal(insecure.elements.get('enrollPanel').hidden,true);
assert.match(insecure.elements.get('error').textContent,/HTTPS/);

const secure=setup('https:');
await drain();
const {elements,requests,context}=secure;
assert.equal(requests[0].url,'/desfire/cards');
assert.equal(requests[0].options.headers['X-Desfire-Admin'],'1');
assert.equal(elements.get('enrollPanel').hidden,false);
assert.equal(elements.get('enableMqtt').disabled,true);
assert.equal(elements.get('mqttTopic').textContent,'Topic: ESP_test/desfire/auth');
assert.equal(elements.get('mqttReader').textContent,'Reader ID: test-reader · Event schema: 2');
assert.equal(elements.get('memory').textContent,'Heap: 128 KiB free · 64 KiB minimum · 32 KiB largest internal block');
assert.equal(elements.get('cards').children[0].children[0].children[0].textContent,'<b>Untrusted name</b>');
elements.get('label').value='Test';
elements.get('aid').value='010203';
elements.get('keyNo').value='0';
elements.get('key').value='0123456789abcdef0123456789abcdef';
elements.get('persistent').checked=true;
await elements.get('enroll').handlers.submit({preventDefault(){}});
assert.equal(requests.length,1,'persistence needs explicit consent');
elements.get('acceptFlashRisk').checked=true;
await elements.get('enroll').handlers.submit({preventDefault(){}});
assert.equal(elements.get('key').value,'');
const post=requests.find(r=>r.options.method==='POST');
assert.ok(post);
assert.deepEqual(JSON.parse(post.options.body),{action:'stage',label:'Test',aid:'010203',keyNo:0,
  key:'0123456789abcdef0123456789abcdef',persistent:true,acceptFlashRisk:true});
await vm.runInContext("mutate({action:'cancel'})",context);
assert.ok(requests.some(r=>r.options.method==='POST'&&JSON.parse(r.options.body).action==='cancel'));
elements.get('acceptBrokerRisk').checked=true;
elements.get('acceptBrokerRisk').handlers.change();
assert.equal(elements.get('enableMqtt').disabled,false);
elements.get('enableMqtt').handlers.click();
await drain();
assert.ok(requests.some(r=>r.options.method==='POST'&&JSON.parse(r.options.body).action==='mqtt'&&JSON.parse(r.options.body).enabled===true));
secure.data.mqttEnabled=true;
await vm.runInContext('refresh()',context);
assert.equal(elements.get('disableMqtt').disabled,false);
elements.get('disableMqtt').handlers.click();
await drain();
assert.ok(requests.some(r=>r.options.method==='POST'&&JSON.parse(r.options.body).action==='mqtt'&&JSON.parse(r.options.body).enabled===false));
secure.data.vaultUnlocked=false;secure.data.storageReady=false;secure.data.mqttEnabled=false;
await vm.runInContext('refresh()',context);
assert.equal(elements.get('enrollPanel').hidden,true);
assert.equal(elements.get('enableMqtt').disabled,true);
assert.equal(elements.get('unlockVault').disabled,true);
elements.get('vaultKey').value='0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20';
elements.get('vaultKey').handlers.input();
assert.equal(elements.get('unlockVault').disabled,false);
elements.get('unlockVault').handlers.click();
await drain();
assert.equal(elements.get('vaultKey').value,'');
assert.ok(requests.some(r=>r.options.method==='POST'&&JSON.parse(r.options.body).action==='vault_unlock'));
console.log('Embedded DESFire admin page: HTTPS, enrollment, vault and MQTT safety checks passed');

// New native provisioning UI: no write request before private backup and explicit confirmation.
const native=setup('https:');await drain();
const n=native.elements;
assert.equal(n.get('provisionPanel').hidden,false);
assert.equal(n.get('inspectCard').disabled,true);
n.get('ownedBlank').checked=true;n.get('provisionName').value='New card';n.get('provisionName').handlers.input();
assert.equal(n.get('inspectCard').disabled,false);
n.get('inspectCard').handlers.click();await drain();
assert.deepEqual(JSON.parse(native.requests.find(r=>r.options.method==='POST').options.body),{action:'provision_inspect',label:'New card',ownedBlankCard:true});
Object.assign(native.data,{provisionPhase:2,provisionUid:'04010203040509',provisionId:'AABBCCDDEEFF00112233445566778899',provisionLabel:'New card',pendingSeconds:180});
await vm.runInContext('refresh()',native.context);
assert.equal(n.get('armCard').disabled,true);
n.get('saveCardKeys').handlers.click();
assert.equal(native.downloads.length,1);
const recovery=JSON.parse(await native.downloads[0].text());
assert.equal(recovery.uid,native.data.provisionUid);
assert.equal(recovery.aid_on_wire,'014B48');
for(const key of ['picc_admin','app_admin','access_key'])assert.match(recovery[key],/^[0-9a-f]{32}$/);
assert.equal(new Set([recovery.picc_admin,recovery.app_admin,recovery.access_key]).size,3);
assert.equal(n.get('armCard').disabled,true);
n.get('savedCardKeys').checked=true;n.get('savedCardKeys').handlers.change();
assert.equal(n.get('armCard').disabled,false);
await n.get('armCard').handlers.click();
const armed=JSON.parse(native.requests.find(r=>r.options.method==='POST'&&JSON.parse(r.options.body).action==='provision_confirm').options.body);
assert.equal(armed.piccKey,recovery.picc_admin);assert.equal(armed.adminKey,recovery.app_admin);assert.equal(armed.accessKey,recovery.access_key);assert.equal(armed.uid,recovery.uid);assert.equal(armed.session,native.data.provisionId);assert.equal(armed.savedCardRecovery,true);assert.equal(armed.confirmWrite,true);
assert.equal(n.get('savedCardKeys').checked,false);
// An inspection session change invalidates downloaded keys in this browser.
n.get('saveCardKeys').handlers.click();n.get('savedCardKeys').checked=true;n.get('savedCardKeys').handlers.change();
native.data.provisionId='00000000000000000000000000000001';await vm.runInContext('refresh()',native.context);
assert.equal(n.get('armCard').disabled,true);
console.log('Native card UI: inspection, unique recovery keys, explicit confirmation and stale-session guard passed');
