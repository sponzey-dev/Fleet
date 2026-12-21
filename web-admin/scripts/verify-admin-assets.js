/** @file Compares actual Controller assets with source/dist and follows browser imports. Produces metadata only. */
import {readFile,readdir} from 'node:fs/promises';
import {dirname,join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {JSDOM} from 'jsdom';
import ts from 'typescript';

const root=dirname(dirname(fileURLToPath(import.meta.url)));
/** @param {Uint8Array} value */
function digest(value){return createHash('sha256').update(value).digest('hex');}
/** @typedef {{path:string,status:number,bytes:number,mime:string,sourceSha256:string,distSha256:string,httpSha256:string}} AssetProof */

/** Verifies public static responses; this does not authenticate or run Fleet jobs.
 * @param {string} origin Explicit loopback origin of the owned Controller or synthetic fixture.
 * @param {{distDirectory?:string}} [options] Fixed artifact location; tests use an owned export. The CLI always checks web-admin/dist.
 */
export async function verifyAdminAssets(origin,{distDirectory=join(root,'dist')}={}){
  let base;try{base=new URL(origin);}catch{throw new Error('An explicit loopback origin is required.');}
  if(base.origin!==origin||base.hostname!=='127.0.0.1'||!['http:','https:'].includes(base.protocol))throw new Error('An explicit loopback origin is required.');
  const runtime=(await readdir(root)).filter(file=>file.endsWith('.js')).sort();
  const files=['index.html','styles.css','api.schema.json',...runtime];
  const fileForPath=new Map(files.map(file=>[file==='index.html'?'/admin/':`/admin/${file}`,file]));
  /** @type {AssetProof[]} */ const assets=[];
  /** @type {Map<string,string>} */ const content=new Map();
  const lifetime=AbortSignal.timeout(30000);
  /** @param {string} path */
  async function check(path){
    if(content.has(path))return;
    const url=new URL(path,origin),file=fileForPath.get(url.pathname);
    if(!file||url.origin!==origin||url.username||url.password)throw new Error('Browser reference is not an embedded Admin asset.');
    const [source,dist]=await Promise.all([readFile(join(root,file)),readFile(join(distDirectory,file))]);
    const sourceSha256=digest(source),distSha256=digest(dist);
    if(sourceSha256!==distSha256)throw new Error(`Admin source/dist body mismatch: ${url.pathname}`);
    const response=await fetch(url,{signal:AbortSignal.any([lifetime,AbortSignal.timeout(5000)])});
    const mime=file.endsWith('.html')?'text/html':file.endsWith('.css')?'text/css':file.endsWith('.json')?'application/json':'application/javascript';
    if(response.status!==200){await response.body?.cancel();throw new Error(`Admin asset HTTP failure: ${url.pathname}`);}
    if(response.headers.get('content-type')?.split(';')[0].trim()!==mime){await response.body?.cancel();throw new Error(`Admin asset MIME mismatch: ${url.pathname}`);}
    if(!response.body)throw new Error(`Admin asset body mismatch: ${url.pathname}`);
    const reader=response.body.getReader();
    /** @type {Uint8Array[]} */ const chunks=[];let bytes=0;
    try{
      while(true){const next=await reader.read();if(next.done)break;bytes+=next.value.byteLength;
        if(bytes>source.byteLength)throw new Error(`Admin asset body mismatch: ${url.pathname}`);
        chunks.push(next.value);
      }
    }finally{await reader.cancel();reader.releaseLock();}
    const body=Buffer.concat(chunks),httpSha256=digest(body);
    if(httpSha256!==sourceSha256)throw new Error(`Admin asset body mismatch: ${url.pathname}`);
    assets.push({path:url.pathname,status:response.status,bytes,mime,sourceSha256,distSha256,httpSha256});content.set(path,body.toString('utf8'));
  }
  for(const path of fileForPath.keys())await check(path);
  /** @param {string} reference @param {string} parent */
  function referencePath(reference,parent){
    const url=new URL(reference,new URL(parent,origin));
    if(url.origin!==origin||url.username||url.password||!fileForPath.has(url.pathname))throw new Error('Browser reference is not an embedded Admin asset.');
    return url.pathname+url.search;
  }
  /** @type {string[]} */ const pending=[];
  const html=content.get('/admin/');if(html===undefined)throw new Error('Admin entrypoint was not verified.');
  const dom=new JSDOM(html);
  try{
    for(const link of dom.window.document.querySelectorAll('link[rel="stylesheet"]')){
      const href=link.getAttribute('href');if(!href)throw new Error('Admin stylesheet reference is missing.');await check(referencePath(href,'/admin/'));
    }
    for(const script of dom.window.document.querySelectorAll('script[type="module"]')){
      const src=script.getAttribute('src');if(!src)throw new Error('Admin module entrypoint is missing.');pending.push(referencePath(src,'/admin/'));
    }
  }finally{dom.window.close();}
  if(!pending.length)throw new Error('Admin has no browser module entrypoint.');
  /** @type {Set<string>} */ const modules=new Set();
  while(pending.length){
    const path=pending.pop();if(path===undefined||modules.has(path))continue;
    await check(path);modules.add(path);const source=content.get(path);if(source===undefined)throw new Error('Admin module was not verified.');
    const ast=ts.createSourceFile(path,source,ts.ScriptTarget.Latest,true,ts.ScriptKind.JS);
    /** @param {string} specifier */
    const add=specifier=>{
      if(!specifier.startsWith('.')&&!specifier.startsWith('/admin/'))throw new Error('Browser module imports a nonembedded dependency.');
      const target=referencePath(specifier,path);if(!new URL(target,origin).pathname.endsWith('.js'))throw new Error('Browser module imports a non-JavaScript asset.');pending.push(target);
    };
    /** @param {import('typescript').Node} node */
    function visit(node){
      if((ts.isImportDeclaration(node)||ts.isExportDeclaration(node))&&node.moduleSpecifier&&ts.isStringLiteralLike(node.moduleSpecifier))add(node.moduleSpecifier.text);
      if(ts.isCallExpression(node)&&node.expression.kind===ts.SyntaxKind.ImportKeyword){const input=node.arguments[0];if(!input||!ts.isStringLiteralLike(input))throw new Error('Browser has an unverifiable dynamic module import.');add(input.text);}
      ts.forEachChild(node,visit);
    }
    visit(ast);
  }
  for(const file of runtime)if(![...modules].some(path=>new URL(path,origin).pathname===`/admin/${file}`))throw new Error('A browser runtime source is outside the entrypoint import closure.');
  return {origin,assets,modules:[...modules].sort()};
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try{console.log(JSON.stringify(await verifyAdminAssets(process.argv[2]??'')));}
  catch(error){console.error(error instanceof Error?error.message:'Admin asset proof failed.');process.exitCode=1;}
}
