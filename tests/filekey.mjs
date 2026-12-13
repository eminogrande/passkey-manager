// Offline, synthetic interoperability test. No user files, credentials, relay, browser or Android UI.
// FileKey's own web enrollment, PRF, identity, file encryption and decryption run unmodified.
// Only the navigator.credentials boundary is adapted to pmtool's JSON protocol.
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {createHash, createHmac, generateKeyPairSync, randomBytes, verify, createPublicKey} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
let tool = resolve(process.argv[2] || './pmtool');
const fk = await import(pathToFileURL(resolve('filekey-build/src/index.js')));
const web = await import(pathToFileURL(resolve('filekey-build/web/webauthn.js')));
const origin = 'https://filekey.app';
const b64 = v => Buffer.from(v).toString('base64url');
const un64 = v => Buffer.from(v,'base64url');
const sha = b => createHash('sha256').update(b).digest();
const flip = base64 => {const b=un64(base64); b[b.length-1]^=1; return b64(b)};
const ns = new fk.Namespace('filekey.app');
const namespaces = new fk.NamespaceSet([ns.canonicalRpId]);
let device;
let pub, id, signingChecks = 0, browserHash = false;

function call(req){
  const r=spawnSync(tool,[],{input:JSON.stringify(req),encoding:'utf8',timeout:60000});
  if(r.error) throw r.error;
  if(r.status!==0 && !r.stdout.trim()) throw new Error('pmtool failed: '+r.stderr.slice(0,200));
  const result = JSON.parse(r.stdout);
  if(result.error) throw new Error('provider rejected: '+result.error);
  assert.equal(r.status,0);
  return result;
}
function ceremony(op,{publicKey}){
  const options=JSON.parse(JSON.stringify(publicKey,(_,v)=>
    (v instanceof ArrayBuffer || ArrayBuffer.isView(v))?b64(v):v));
  // For a privileged browser request the caller supplies a clientDataHash
  // and holds on to its own original clientDataJSON when verifying.
  const clientBytes=Buffer.from(JSON.stringify({type:'webauthn.'+op,challenge:options.challenge,origin,crossOrigin:false}));
  const hash=browserHash?b64(sha(clientBytes)):undefined;
  const res=call({...device,op,origin,options,hash});
  const cred=res.response;
  assert.equal(cred.type,'public-key');
  assert.equal(cred.rawId,cred.id);
  const ext=cred.clientExtensionResults;
  if(op==='create'){
    assert.equal(ext.prf.enabled,true);
    assert.ok(res.blob);
    device.blob=res.blob;
    id=cred.id;
    if(cred.response.publicKey){
      pub=createPublicKey({key:un64(cred.response.publicKey), format:'der',type:'spki'});
    }
  } else {
    assert.equal(cred.id,id);
    const auth=un64(cred.response.authenticatorData);
    assert.deepEqual(auth.subarray(0,32),sha(ns.canonicalRpId));
    assert.equal(auth[32]&5,5,'UP and UV bits expected');
    const client=browserHash?clientBytes:un64(cred.response.clientDataJSON);
    const {challenge,origin:actualOrigin,type}=JSON.parse(client);
    assert.equal(challenge,options.challenge);
    assert.equal(actualOrigin,origin);
    assert.equal(type,'webauthn.get');
    if(pub) {
      assert.ok(verify('sha256',Buffer.concat([auth,sha(client)]),pub,un64(cred.response.signature)));
      signingChecks++;
    }
    const first=ext.prf?.results?.first;
    if(first) ext.prf.results.first=Uint8Array.from(un64(first)).buffer;
  }
  return {getClientExtensionResults:()=>ext};
}
globalThis.location=new URL(origin);
Object.defineProperty(navigator,'credentials',{value:{
  create:x=>ceremony('create',x),get:x=>ceremony('get',x)
}});

const bootstrap=call({op:'init'});
device={local:bootstrap.local,blob:bootstrap.blob};
const {root}=call({op:'recovery',local:device.local});
assert.ok(root===bootstrap.root&&un64(root).length===32,'inconsistent local PRF');
const nostrA=call({...device,op:'identity'}).pubkey;
assert.match(nostrA,/^[0-9a-f]{64}$/);
await web.enrollPasskey('Synthetic FileKey test');
const deviceA={root,blob:device.blob};
const prfA=await web.getPrfSecret();
const alice=await fk.deriveIdentityFromPrf(prfA,ns);
const bob=await fk.deriveIdentityFromPrf(randomBytes(32),ns);
const plaintext=Uint8Array.from(randomBytes(2*fk.CHUNK_SIZE+19));
const metadata={filename:'sample.bin',mimeType:'application/octet-stream',createdAtUnixMs:0,extras:new Map()};
const own=await fk.encryptToSelf({identity:alice,plaintext,metadata});
const shared=await fk.encryptToShareKey({
  senderIdentity:bob,recipientShareKey:fk.encodeShareKey(alice.staticPkRaw,ns),
  namespaces,plaintext,metadata
});
console.log('PASS  FileKey WebAuthn enrollment, PRF and encryption ('+plaintext.length+' bytes)');
// The optional relay fixture is restricted to the local test machine.
const port=process.env.PM_LOCAL_TEST_PORT;
assert(!port || /^[0-9]{1,5}$/.test(port));
const relay='wss://localhost:'+port+'/demo';
if(port) assert.equal(call({...device,op:'backup',relays:[relay]}).pubkey,nostrA);
device={root:deviceA.root};
// Two-process interoperability can also be exercised across architectures.
if(process.env.PM_SECOND_TOOL) tool=resolve(process.env.PM_SECOND_TOOL);
device.blob=port?call({...device,op:'restore',relays:[relay]}).blob:deviceA.blob;
assert.equal(device.blob,deviceA.blob);
if(port) console.log('PASS  transferred encrypted PKV through local Nostr test relay');
assert.equal(call({...device,op:'identity'}).pubkey,nostrA);
console.log('PASS  local root PRF and recovery key derive the same Nostr public key');
browserHash=true;
const prfB=await web.getPrfSecret();
browserHash=false;
assert.ok(Buffer.from(prfA).equals(prfB),'PRF changed');
const restored=await fk.deriveIdentityFromPrf(prfB,ns);
assert.deepEqual(alice.staticPkRaw,restored.staticPkRaw);
console.log('PASS  same identity after reopening encrypted PKV in a new provider process');
const decrypt=(file,identity)=>fk.decrypt({file,namespaces,resolveIdentity:async()=>identity});
for(const [file,suite] of [[own,2],[shared,1]]){
  const result=await decrypt(file,restored);
  assert.equal(result.suiteId,suite);
  assert.equal(result.metadata.filename,metadata.filename);
  assert.ok(Buffer.from(result.plaintext).equals(plaintext),'plaintext mismatch');
  if(suite===1) assert.deepEqual(result.senderPkRaw,bob.staticPkRaw);
  const tampered=file.slice();tampered[tampered.length-1]^=1;
  await assert.rejects(decrypt(tampered,restored));
  await assert.rejects(decrypt(file,bob));
  console.log('PASS  '+(suite===2?'self':'shared')+' file restored byte-for-byte, wrong key and tampering rejected');
}
for (const field of ['blob','root']) {
  device={...deviceA,[field]:flip(deviceA[field])};
  await assert.rejects(web.getPrfSecret(),/provider rejected/);
}
console.log('PASS  corrupted PKV and wrong bootstrap secret rejected');

// Generate a synthetic external manager's key and an independent WebAuthn/CTAP
// result. No import capability is assumed for any named commercial manager.
const keyPair=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
pub=keyPair.publicKey;
id=b64(randomBytes(32));
const withUV=randomBytes(32);
const credential={
  type:'passkey',credentialId:id,rpId:'filekey.app',userHandle:b64(randomBytes(16)),
  username:'Fixture',userDisplayName:'Fixture',
  key:b64(keyPair.privateKey.export({type:'pkcs8',format:'der'})),
  fido2Extensions:{hmacCredentials:{algorithm:'hmac-sha256',
    credWithUV:b64(withUV),credWithoutUV:b64(randomBytes(32))}}
};
const cxfSalt=sha(Buffer.concat([Buffer.from('WebAuthn PRF\x00'),fk.PRF_INPUT_SALT]));
const before=createHmac('sha256',withUV).update(cxfSalt).digest();
const original=await fk.deriveIdentityFromPrf(before,ns);
const existing=await fk.encryptToSelf({identity:original,plaintext,metadata});
function importCredential(c,hasPRF) {
  const root=b64(randomBytes(32));
  const exchange={accounts:[{items:[{credentials:[c]}]}]};
  const {blob,entries}=call({op:'import',root,exchange});
  assert.equal(entries.length,1);
  assert.equal(entries[0].prf,hasPRF);
  device={root,blob};
}
importCredential(credential,true);
const imported=await web.getPrfSecret();
assert.ok(before.equals(imported),'imported seed changed the PRF');
const migrated=await fk.deriveIdentityFromPrf(imported,ns);
assert.ok(Buffer.from((await decrypt(existing,migrated)).plaintext).equals(plaintext));
console.log('PASS  synthetic CXF import preserved access to a pre-existing FileKey file');
importCredential({...credential,fido2Extensions:undefined},false);
await assert.rejects(web.getPrfSecret(),/no PRF output returned/);
console.log('PASS  missing CXF HMAC seeds caused FileKey to refuse the passkey');
if(pub) console.log('PASS  independently verified '+signingChecks+' WebAuthn assertion signatures');

// An optional disposable fixture for cross-device verification. Everyone with
// this file set can use the same key. Never mix this identity with a real vault.
if (['--make-demo','--verify-demo'].includes(process.argv[3])) {
  const {mkdirSync,writeFileSync,readFileSync}=await import('node:fs');
  const dir=resolve(process.argv[4]);
  const assetDir=process.argv[3]==='--verify-demo'&&process.argv[5]?resolve(process.argv[5]):dir;
  const load=file=>readFileSync(resolve(['key.txt','demo.pkv'].includes(file)?assetDir:dir,file));
  if(process.argv[3]==='--make-demo') {
    mkdirSync(dir);
    const save=(file,b)=>writeFileSync(resolve(dir,file),b,{flag:'wx'});
    device={root:b64(randomBytes(32))};
    await web.enrollPasskey('Public demo • test only');
    const identity=await fk.deriveIdentityFromPrf(await web.getPrfSecret(),ns);
    const message='Passkey Manager + FileKey\nThe same passkey opened this file.\nPublic demo only. Never use this key for private data.\n';
    const content=new TextEncoder().encode(message);
    const file=await fk.encryptToSelf({identity,plaintext:content,metadata:{...metadata,filename:'demo.txt',mimeType:'text/plain'}});
    save('demo.pkv',un64(device.blob));
    save('key.txt',device.root);
    save('demo.txt',content);
    save('demo.txt.filekey',file);
  }
  device={root:load('key.txt').toString(),blob:b64(load('demo.pkv'))};
  const [entry]=call({...device,op:'list'}).entries;
  assert.equal(entry.rp,'filekey.app');
  assert.equal(entry.name,'Public demo • test only');
  id=entry.id;
  // The shipped demo bundle doesn't need an external copy of the public key.
  pub=undefined;
  browserHash=true;
  const demoSecret=await web.getPrfSecret();
  console.log('Public demo PRF SHA-256 '+sha(demoSecret).toString('hex'));
  const second=await fk.deriveIdentityFromPrf(demoSecret,ns);
  const result=await decrypt(Uint8Array.from(load('demo.txt.filekey')),second);
  assert.equal(result.metadata.filename,'demo.txt');
  assert.deepEqual(Buffer.from(result.plaintext),load('demo.txt'));
  console.log('PASS  reloaded public demo PKV and decrypted demo.txt.filekey');
}
