import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const header=fs.readFileSync(new URL('../main/include/DesfireAdminPage.hpp',import.meta.url),'utf8');
const code=header.match(/<script>([\s\S]*?)<\/script>/)?.[1];
assert.ok(code,'embedded script exists');
assert.ok(header.includes('id="enrollPanel" hidden'));
assert.ok(!header.includes('<script src='));
assert.ok(!header.includes('localStorage') && !header.includes('sessionStorage'));
assert.ok(Buffer.byteLength(header)<20*1024,'admin page budget');

class Element {
  constructor(){this.textContent='';this.value='';this.checked=false;this.hidden=false;this.disabled=false;this.children=[];this.handlers={}}
  append(...items){this.children.push(...items)}
  replaceChildren(...items){this.children=items}
  addEventListener(event,handler){this.handlers[event]=handler}
}
function setup(protocol){
  const elements=new Map([...header.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new Element()]));
  const requests=[];
  const data={storageReady:true,rngReady:true,vaultExists:true,vaultUnlocked:true,legacyPresent:false,supportedReader:true,pendingSeconds:0,status:'Ready',mqttEnabled:false,mqttReady:true,mqttConnected:true,mqttVerifiedTransport:true,clockReady:true,mqttTopic:'ESP_test/desfire/auth',cards:[
    {uid:'04010203040506',label:'<b>Untrusted name</b>',persistent:false,revoked:false}
  ]};
  const context=vm.createContext({
    document:{getElementById(id){assert.ok(elements.has(id),id);return elements.get(id)},createElement(){return new Element()}},
    location:{protocol},window:{addEventListener(){}},TextEncoder,confirm:()=>true,
    setInterval(){},
    fetch:async(url,options)=>{
      requests.push({url,options});
      return {ok:true,status:200,json:async()=>options.method==='GET'?{success:true,data}:{success:true}};
    }
  });
  vm.runInContext(code,context);
  return {elements,requests,data,context};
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
