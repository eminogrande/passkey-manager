// node tests/nuri.mjs ./pmtool    (optionally set PM_SECOND_TOOL for reopening)
// Offline WebAuthn request-shape test. No website code, wallet, accounts or relay.
// Only disposable credentials are generated. Secrets stay off argv and stdout.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, createPublicKey, randomBytes, verify} from 'node:crypto';
import {resolve} from 'node:path';

let tool = resolve(process.argv[2] || './pmtool');
const b64 = bytes => Buffer.from(bytes).toString('base64url');
const decode = text => Buffer.from(text, 'base64url');
const sha = bytes => createHash('sha256').update(bytes).digest();
const random = n => b64(randomBytes(n));
const nuri = {origin:'https://app.nuri.com', rp:'nuri.com', label:'Nuri Wallet'};
const filekey = {origin:'https://filekey.app', rp:'filekey.app', label:'FileKey'};
const salt = b64(Buffer.from('nuri-prf-salt-v1', 'utf8'));
const prf = first => ({prf:{eval:{first}}});
const transports = ['internal','hybrid','usb','nfc','ble'];

function call(request, reject = false) {
  const child = spawnSync(tool, [], {
    input: JSON.stringify(request), encoding:'utf8', timeout:60000
  });
  if (child.error) throw child.error;
  assert.equal(child.status, 0, 'provider process failed');
  const result = JSON.parse(child.stdout);
  if (reject) {
    assert.ok(result.error && !result.response && !result.blob, 'unsafe request succeeded');
  } else if (result.error) {
    throw new Error(request.op + ' failed: ' + result.error);
  }
  return result;
}

const initial = call({op:'init'});
let device = {local:initial.local, blob:initial.blob};

// The browser retains these exact bytes, supplying only their hash to Android.
// Order the properties differently from the provider's standalone JSON encoder
// so ignoring the supplied hash cannot accidentally pass signature verification.
function request(op, origin, fields, id) {
  const options = {...fields, challenge:random(32), timeout:60000};
  const client = JSON.stringify({origin, type:'webauthn.'+op, challenge:options.challenge, crossOrigin:false});
  return {...device, op, origin, options, hash:b64(sha(client)), id};
}

function registration(site) {
  return request('create', site.origin, {
    rp:{id:site.rp, name:site.label},
    user:{id:random(16), name:site.label, displayName:site.label},
    pubKeyCredParams:[{type:'public-key', alg:-7}],
    authenticatorSelection:{residentKey:'required', requireResidentKey:true, userVerification:'required'},
    attestation:'none', extensions:site.rp === nuri.rp ? prf(salt) : {prf:{}}
  });
}

function checkAuth(credential, rp) {
  assert.equal(credential.type, 'public-key');
  assert.equal(credential.rawId, credential.id);
  const data = decode(credential.response.authenticatorData);
  assert.deepEqual(data.subarray(0,32), sha(rp), 'wrong RP ID hash');
  assert.equal(data[32] & 5, 5, 'missing user presence or verification');
  return data;
}

function register(site, usePRF = true) {
  const req = registration(site);
  if (!usePRF) delete req.options.extensions;
  const saved = call(req);
  assert.ok(saved.blob && saved.blob !== device.blob);
  device.blob = saved.blob;
  const cred = saved.response;
  const data = checkAuth(cred, site.rp);
  assert.ok(data[32] & 0x40, 'missing attested credential data');
  assert.equal(b64(data.subarray(55,55 + data.readUInt16BE(53))), cred.id);
  assert.equal(cred.response.publicKeyAlgorithm, -7);
  const key = createPublicKey({key:decode(cred.response.publicKey), format:'der', type:'spki'});
  assert.equal(key.asymmetricKeyType, 'ec');
  assert.equal(key.asymmetricKeyDetails.namedCurve, 'prime256v1');
  const extension = cred.clientExtensionResults.prf;
  if (usePRF) assert.equal(extension.enabled, true);
  else assert.equal(extension, undefined);
  return {...site, id:cred.id, user:req.options.user.id, key, first:extension?.results?.first};
}

function assertion(site, named, first, selected) {
  return request('get', site.origin, {
    rpId:site.rp, userVerification:'required',
    allowCredentials:named ? [{type:'public-key', id:site.id, transports}] : [],
    ...(first === undefined ? {} : {extensions:prf(first)})
  }, selected);
}

function check(site, req) {
  const cred = call(req).response;
  assert.equal(cred.id, site.id);
  assert.equal(cred.response.userHandle, site.user);
  const auth = checkAuth(cred, site.rp);
  const signed = Buffer.concat([auth,decode(req.hash)]);
  const signature = decode(cred.response.signature);
  assert.ok(verify('sha256', signed, site.key, signature), 'ES256 assertion verification failed');
  signed[signed.length - 1] ^= 1;
  assert.ok(!verify('sha256', signed, site.key, signature), 'altered client data accepted');
  const result = cred.clientExtensionResults?.prf;
  if (!req.options.extensions) {
    assert.ok(result === undefined, 'plain signing unexpectedly returned PRF data');
    return;
  }
  const first = result?.results?.first;
  assert.ok(first && decode(first).length === 32, 'missing 32-byte PRF result');
  return first;
}

const wallet = register(nuri);
assert.ok(wallet.first && decode(wallet.first).length === 32, 'creation PRF unavailable');
assert.ok(check(wallet, assertion(wallet,true,salt)) === wallet.first, 'named assertion PRF changed');
assert.ok(check(wallet, assertion(wallet,false,salt)) === wallet.first, 'discoverable PRF changed');
check(wallet, assertion(wallet,true));
console.log('PASS  Nuri request shapes: creation PRF, named and discoverable PRF, plain ES256 signing');

const file = register(filekey);
const fileFirst = check(file, assertion(file,false,salt));
assert.ok(fileFirst !== wallet.first, 'same input produced identical results across sites');
const {root} = call({op:'recovery', local:device.local});
assert.ok(root === initial.root && decode(root).length === 32);
device = {root, blob:device.blob};
if (process.env.PM_SECOND_TOOL) tool = resolve(process.env.PM_SECOND_TOOL);
call({...device, op:'list', root:random(32)}, true);
assert.equal(call({...device, op:'list'}).entries.length, 2);
assert.ok(check(wallet, assertion(wallet,false,salt,wallet.id)) === wallet.first, 'restored PRF changed');
assert.ok(check(file, assertion(file,false,salt)) === fileFirst, 'FileKey credential changed');
assert.ok(check(wallet, assertion(wallet,true,random(16))) !== wallet.first, 'salt ignored');
check(wallet, assertion(wallet,true));
console.log('PASS  Recovery reopened the encrypted vault with both credentials, signatures and PRFs intact');

for (const [a,b] of [[wallet,file],[file,wallet]]) {
  call(assertion(a,false,salt,b.id), true); // selected ID belongs to another RP
  call(assertion({...a,id:b.id},true,salt), true); // foreign ID in allowCredentials
  call(assertion({...a,origin:b.origin},false,salt), true); // wrong browser origin for RP
}
for (const origin of ['https://login.nuri.com','https://nested.app.nuri.com']) {
  assert.equal(check(wallet, assertion({...wallet,origin},false,salt)), wallet.first);
}
const generic = register({origin:'https://login.service.example.co.uk',rp:'example.co.uk',label:'Disposable test'});
check(generic, assertion({...generic,origin:'https://shop.example.co.uk'},true));
for (const rp of ['co.uk','github.io','pages.dev','one.ck']) {
  call(registration({origin:'https://tenant.'+rp,rp,label:'Invalid parent'}),true);
}
for (const origin of ['https://evilnuri.com','https://app.nudi.com',
                      'https://app.nuri.com.example','http://app.nuri.com']) {
  call(registration({...nuri,origin}), true);
  call(assertion({...wallet,origin},false,salt), true);
}
console.log('PASS  Parent domains and site isolation verified, shared suffixes and lookalikes rejected');

// A fresh host each run prevents site-specific exceptions from passing this test.
const domain = randomBytes(10).toString('hex') + '.example';
const plain = register({origin:'https://enroll.' + domain, rp:domain, label:'Test'}, false);
check(plain, assertion({...plain,origin:'https://signin.' + domain},true));
call(assertion({...plain,origin:'https://not' + domain},true),true);
console.log('PASS  Random parent domain, ES256 registration and sign-in without extensions');
