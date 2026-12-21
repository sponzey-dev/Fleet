/** @file Rejects stale/missing/wrong-MIME browser assets using an owned static HTTP fixture. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFile,readdir,mkdtemp,copyFile,rm,writeFile} from 'node:fs/promises';
import {dirname,join,basename} from 'node:path';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';

const root=dirname(dirname(fileURLToPath(import.meta.url)));
/** @param {'normal'|'missing'|'mime'|'stale'} kind @param {(origin:string,distDirectory:string)=>Promise<void>} action */
async function staticFixture(kind,action){
  const distDirectory=await mkdtemp(join(tmpdir(),'fleet-admin-assets-'));
  const server=createServer(async(request,response)=>{
    const path=new URL(request.url??'/','http://127.0.0.1').pathname;
    const name=path==='/admin/'?'index.html':basename(path);
    if(!path.startsWith('/admin/')||!/^[\w.-]+\.(?:html|css|js|json)$/.test(name)||(kind==='missing'&&name==='app.js')){response.writeHead(404);response.end();return;}
    try{
      const body=await readFile(join(root,name));
      const mime=name.endsWith('.html')?'text/html':name.endsWith('.css')?'text/css':name.endsWith('.json')?'application/json':'application/javascript';
      response.writeHead(200,{'Content-Type':kind==='mime'&&name==='styles.css'?'application/json':mime});
      response.end(kind==='stale'&&name==='app.js'?'export const obsolete=true;':body);
    }catch{response.writeHead(404);response.end();}
  });
  try{
    const files=['index.html','styles.css','api.schema.json',...(await readdir(root)).filter(name=>name.endsWith('.js'))];
    await Promise.all(files.map(name=>copyFile(join(root,name),join(distDirectory,name))));
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',()=>resolve(undefined));});
    const address=server.address();assert(address&&typeof address!=='string');
    await action(`http://127.0.0.1:${address.port}`,distDirectory);
  }finally{
    server.closeAllConnections();
    try{if(server.listening)await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve(undefined)));}
    finally{await rm(distDirectory,{recursive:true,force:true});}
  }
}

test('asset proof compares source/dist/HTTP and the actual runtime import closure',async()=>{
  const {verifyAdminAssets}=await import('./verify-admin-assets.js');
  await staticFixture('normal',async (origin,distDirectory)=>{
    const result=await verifyAdminAssets(origin,{distDirectory});assert.equal(result.assets.length,14);assert.equal(result.modules.length,11);
    assert(result.assets.every(asset=>asset.status===200&&asset.sourceSha256===asset.distSha256&&asset.sourceSha256===asset.httpSha256));
    assert(!result.modules.some(path=>path.includes('/scripts/')||path.includes('/types/')));
  });
});
for(const [kind,message] of /** @type {const} */ ([['missing',/HTTP failure/],['mime',/MIME mismatch/],['stale',/body mismatch/]])){
  test(`asset proof refuses ${kind} compiled responses`,async()=>{
    const {verifyAdminAssets}=await import('./verify-admin-assets.js');
    await staticFixture(kind,async (origin,distDirectory)=>{await assert.rejects(verifyAdminAssets(origin,{distDirectory}),message);});
  });
}
test('asset proof refuses nonloopback or credential-bearing origins before any request',async()=>{
  const {verifyAdminAssets}=await import('./verify-admin-assets.js');
  for(const origin of ['http://example.com','http://user:secret@127.0.0.1','http://127.0.0.1/path'])await assert.rejects(verifyAdminAssets(origin),/loopback origin/);
});
test('asset proof refuses stale exported files even when HTTP matches source',async()=>{
  const {verifyAdminAssets}=await import('./verify-admin-assets.js');
  await staticFixture('normal',async (origin,distDirectory)=>{
    await writeFile(join(distDirectory,'app.js'),'export const obsolete=true;');
    await assert.rejects(verifyAdminAssets(origin,{distDirectory}),/source\/dist body mismatch/);
  });
});
