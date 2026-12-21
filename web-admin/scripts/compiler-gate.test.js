/** @file Exercises actual canonical and release failures in owned copies, never by editing the workspace. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {cpSync,mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,symlinkSync,unlinkSync,realpathSync,existsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {record} from './test-support.js';

const root=dirname(dirname(fileURLToPath(import.meta.url))),repo=dirname(root);
const npm=realpathSync(join(dirname(process.execPath),'npm'));
const environment={...process.env,PATH:dirname(process.execPath)+':'+(process.env.PATH??'')};
const mismatch='\n/** @type {number} */ const typecheckNegativeValue = "not a number";\n';

/** @param {string} cwd @param {string[]} [args] */
function canonical(cwd,args=['run','typecheck','--workspace','web-admin']){
  const result=spawnSync(process.execPath,[npm,...args],{cwd,env:environment,encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024});
  assert.ifError(result.error);assert.notEqual(result.status,null,'canonical process must finish');
  return result;
}

test('canonical typecheck rejects each failure cause and recovers after restoration',async t=>{
  const evidence=join(repo,'target/admin-typecheck');mkdirSync(evidence,{recursive:true,mode:0o700});
  const copy=mkdtempSync(join(evidence,'negative-')),admin=join(copy,'web-admin'),modules=join(copy,'node_modules');
  const shared=join(repo,'node_modules');
  try{
    cpSync(root,admin,{recursive:true,filter:path=>!['node_modules','dist'].includes(path.split('/').at(-1)??'')});
    writeFileSync(join(copy,'package.json'),JSON.stringify({private:true,workspaces:['web-admin']}));
    cpSync(join(repo,'package-lock.json'),join(copy,'package-lock.json'));
    symlinkSync(shared,modules,'dir');
    const healthy=()=>{const r=canonical(copy);assert.equal(r.status,0,r.stderr);};
    healthy();
    /** @param {string} path @param {(source:string)=>string} change @param {(result:ReturnType<typeof canonical>)=>void} inspect */
    function mutate(path,change,inspect){const file=join(admin,path),original=readFileSync(file,'utf8');try{writeFileSync(file,change(original));inspect(canonical(copy));}finally{writeFileSync(file,original);}healthy();}
    /** @param {ReturnType<typeof canonical>} result @param {RegExp} reason */
    function rejected(result,reason){assert.notEqual(result.status,0,'invalid input must fail the canonical command');assert.match(result.stdout+result.stderr,reason);}

    await t.test('type mismatch reports the expected source and TS2322',()=>{
      mutate('api-client.js',s=>s+mismatch,r=>{rejected(r,/api-client\.js\(\d+,\d+\): error TS2322/);assert(!r.stdout.includes('API client type surface check passed'));});
    });
    await t.test('missing compiler fails bootstrap without a global fallback',()=>{
      unlinkSync(modules);mkdirSync(modules);
      try{rejected(canonical(copy),/\[bootstrap\].*compiler/);}finally{rmSync(modules,{recursive:true});symlinkSync(shared,modules,'dir');}healthy();
    });
    await t.test('wrong compiler version fails bootstrap',()=>{
      unlinkSync(modules);mkdirSync(join(modules,'typescript'),{recursive:true});writeFileSync(join(modules,'typescript/package.json'),'{"version":"0.0.0"}');
      try{rejected(canonical(copy),/\[bootstrap\].*version/);}finally{rmSync(modules,{recursive:true});symlinkSync(shared,modules,'dir');}healthy();
    });
    await t.test('effective strict subflag relaxation is rejected',()=>{
      mutate('tsconfig.json',s=>{const c=record(JSON.parse(s));record(c.compilerOptions).strictNullChecks=false;return JSON.stringify(c);},r=>rejected(r,/\[config\].*strictNullChecks/));
    });
    await t.test('excluded root is rejected even when another program imports it',()=>{
      mutate('tsconfig.json',s=>{const c=record(JSON.parse(s));c.exclude=['app.js'];return JSON.stringify(c);},r=>rejected(r,/\[coverage\].*roots/));
    });
    await t.test('new nested source outside the program union is rejected',()=>{
      const directory=join(admin,'scripts/unchecked');mkdirSync(directory);writeFileSync(join(directory,'unchecked.js'),'export const unchecked=1;\n');
      try{rejected(canonical(copy),/\[coverage\].*unchecked\.js/);}finally{rmSync(directory,{recursive:true});}healthy();
    });
    await t.test('file-level suppression cannot turn an error into success',()=>{
      mutate('api-client.js',s=>'// @ts-nocheck\n'+s+mismatch,r=>rejected(r,/\[config\].*api-client\.js.*suppression/));
    });
    await t.test('compiler-pass API surface mismatch fails independently',()=>{
      mutate('api.schema.json',s=>{const c=record(JSON.parse(s));assert(Array.isArray(c.endpoints));record(c.endpoints[0]).name='missingClientMethod';return JSON.stringify(c);},r=>{
        rejected(r,/API client must expose missingClientMethod/);assert.match(r.stdout,/strict compiler checks passed/);
      });
    });
    await t.test('local release entrypoint stops before all later gates',()=>{
      const scripts=join(copy,'scripts'),shims=join(copy,'shims');mkdirSync(scripts);mkdirSync(shims);
      cpSync(join(repo,'scripts/release_readiness_gate.sh'),join(scripts,'release_readiness_gate.sh'));
      writeFileSync(join(shims,'cargo'),'#!/usr/bin/env node\nrequire("node:fs").writeFileSync(require("node:path").join(__dirname,"later-gate-reached"),"yes");\n',{mode:0o700});
      const file=join(admin,'api-client.js'),original=readFileSync(file,'utf8');
      try{
        writeFileSync(file,original+mismatch);
        const r=spawnSync('/bin/sh',[join(scripts,'release_readiness_gate.sh')],{cwd:copy,env:{...environment,PATH:shims+':'+environment.PATH},encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024});
        assert.ifError(r.error);assert.notEqual(r.status,0);assert(!existsSync(join(shims,'later-gate-reached')),'strict failure must stop before Cargo or other later gates');assert.match(r.stdout+r.stderr,/TS2322/);
      }finally{writeFileSync(file,original);}healthy();
    });
  }finally{rmSync(copy,{recursive:true,force:true});}
});
