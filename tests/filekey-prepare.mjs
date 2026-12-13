// Test-only. Run in a disposable directory that contains a FileKey reference/ checkout.
// Reuse package integrity hashes from upstream's lockfile and disable package scripts.
import {readFileSync, writeFileSync, mkdirSync, readdirSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {resolve} from 'node:path';

const lock = JSON.parse(readFileSync('reference/bun.lock','utf8').replace(/,(\s*[\]}])/g, '$1'));
const dependencies = {};
const packages = {'': {dependencies}};
for (const name of ['typescript','@hpke/common','@hpke/core','@noble/curves','@noble/hashes','@scure/base','@scure/bip39']) {
  const [spec,,meta,integrity] = lock.packages[name];
  const version = spec.slice(name.length+1);
  const url = 'https://registry.npmjs.org/'+name+'/-/'+name.split('/').at(-1)+'-'+version+'.tgz';
  dependencies[name] = version;
  packages['node_modules/'+name] = {version, resolved:url, integrity, ...meta};
}
mkdirSync('filekey-build');
process.chdir('filekey-build');
writeFileSync('package.json',JSON.stringify({type:'module',private:true,dependencies}));
writeFileSync('package-lock.json',JSON.stringify({lockfileVersion:3,packages}));
execFileSync('npm',['ci','--ignore-scripts','--no-audit','--no-fund'],{stdio:'inherit'});
const ts = createRequire(resolve('package.json'))('typescript');
for(const dir of ['src','web']){
  mkdirSync(dir);
  const names = dir==='web'?['webauthn.ts']:readdirSync('../reference/src').filter(n=>n.endsWith('.ts'));
  for(const name of names){
    const {outputText} = ts.transpileModule(readFileSync('../reference/'+dir+'/'+name,'utf8'),{compilerOptions:{
      target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext
    }});
    writeFileSync(dir+'/'+name.replace(/\.ts$/,'.js'),outputText);
  }
}
