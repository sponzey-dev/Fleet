/** @file Runs the locked local compiler after effective-config and complete-source checks. No download or global fallback. */
import {existsSync,readFileSync,readdirSync} from 'node:fs';
import {dirname,join,relative,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {record} from './test-support.js';

const root=dirname(dirname(fileURLToPath(import.meta.url))),repo=dirname(root);
const version='5.9.3';
/** A classified tool failure; compiler exit codes are preserved. */
class GateError extends Error{
  /** @param {'bootstrap'|'config'|'coverage'|'compiler'} stage @param {string} message @param {number} [code] */
  constructor(stage,message,code=1){super(`[${stage}] ${message}`);this.code=code;}
}

/** @param {string} file @param {'bootstrap'|'config'|'coverage'} stage */
function jsonObject(file,stage){
  try{return record(JSON.parse(readFileSync(file,'utf8')));}
  catch{throw new GateError(stage,`Cannot read object metadata: ${relative(repo,file)}`);}
}
/** @param {unknown} value @param {string} name @returns {string[]} */
function names(value,name){
  if(!Array.isArray(value))throw new GateError('coverage',`${name} must list paths`);
  return value.map(item=>{
    if(typeof item!=='string')throw new GateError('coverage',`${name} must contain text paths`);
    return item;
  });
}
/** @param {string} path */
function localName(path){return relative(root,resolve(root,path)).split(sep).join('/');}
/** @param {string} directory @returns {string[]} */
function maintainedSources(directory){
  return readdirSync(directory,{withFileTypes:true}).flatMap(entry=>{
    if(['node_modules','dist'].includes(entry.name))return [];
    const path=join(directory,entry.name);
    if(entry.isDirectory())return maintainedSources(path);
    return /\.(?:[cm]?js|[cm]?ts)$/.test(entry.name)?[localName(path)]:[];
  });
}

function check(){
  const manifest=jsonObject(join(root,'package.json'),'bootstrap');
  if(record(manifest.devDependencies).typescript!==version)throw new GateError('bootstrap',`Development compiler must pin TypeScript version ${version}`);
  const candidates=[join(root,'node_modules/typescript'),join(repo,'node_modules/typescript')];
  const installed=candidates.find(path=>existsSync(join(path,'package.json')));
  if(!installed)throw new GateError('bootstrap','Local compiler is missing; run the locked development install');
  if(jsonObject(join(installed,'package.json'),'bootstrap').version!==version)throw new GateError('bootstrap',`Installed compiler version must be ${version}`);
  const lock=jsonObject(join(repo,'package-lock.json'),'bootstrap');
  const key=relative(repo,installed).split(sep).join('/');
  if(record(record(lock.packages)[key]).version!==version)throw new GateError('bootstrap',`Compiler lock version must be ${version}`);
  const cli=join(installed,'bin/tsc');
  if(!existsSync(cli))throw new GateError('bootstrap','Local compiler entrypoint is missing');

  /** @param {string[]} args @param {'bootstrap'|'config'|'coverage'|'compiler'} stage @param {boolean} [inherit] */
  function compiler(args,stage,inherit=false){
    const result=spawnSync(process.execPath,[cli,...args],{cwd:root,encoding:'utf8',stdio:inherit?'inherit':'pipe',timeout:120000,maxBuffer:16*1024*1024});
    if(result.error||result.status===null)throw new GateError(stage,'Local compiler did not finish');
    if(result.status!==0){
      if(!inherit){process.stdout.write(result.stdout??'');process.stderr.write(result.stderr??'');}
      throw new GateError(stage,'Local compiler rejected this input',result.status);
    }
    return result.stdout??'';
  }
  if(compiler(['--version'],'bootstrap').trim()!==`Version ${version}`)throw new GateError('bootstrap',`Compiler executable version must be ${version}`);
  const targets=jsonObject(join(root,'typecheck-targets.json'),'coverage');
  const baseline=names(targets.baseline,'baseline');
  if(targets.schema_version!==1||baseline.length!==26||new Set(baseline).size!==26)throw new GateError('coverage','Protected baseline must contain 26 distinct sources');
  const browser=names(targets.browser_entrypoints,'browser roots').sort(),node=names(targets.node_entrypoints,'Node roots').sort();
  if(!browser.includes('scripts/measure-output-render.js')||node.includes('scripts/measure-output-render.js'))throw new GateError('coverage','Browser-console tool must remain a browser root');
  /** @type {Set<string>} */ const covered=new Set();
  const configs=['tsconfig.json','tsconfig.node.json'];
  for(const [index,config] of configs.entries()){
    /** @type {Record<string,unknown>} */ let effective;
    try{effective=record(JSON.parse(compiler(['--showConfig','--pretty','false','--project',config],'config')));}
    catch(error){if(error instanceof GateError)throw error;throw new GateError('config',`Invalid effective config: ${config}`);}
    const options=record(effective.compilerOptions);
    for(const flag of ['allowJs','checkJs','strict','noEmit'])if(options[flag]!==true)throw new GateError('config',`${config} must retain ${flag}`);
    for(const flag of ['noImplicitAny','noImplicitThis','strictNullChecks','strictFunctionTypes','strictBindCallApply','strictPropertyInitialization','strictBuiltinIteratorReturn','alwaysStrict','useUnknownInCatchVariables']){
      if(options[flag]===false)throw new GateError('config',`${config} must retain ${flag}`);
    }
    for(const flag of ['skipLibCheck','noCheck','noResolve'])if(options[flag]===true)throw new GateError('config',`${config} cannot enable ${flag}`);
    const types=names(options.types,`${config} ambient types`);
    if(JSON.stringify(types)!==JSON.stringify(index===0?[]:['node']))throw new GateError('config',`${config} ambient types differ from its execution environment`);
    const roots=names(effective.files,`${config} roots`).map(localName).filter(path=>path.endsWith('.js')).sort();
    if(JSON.stringify(roots)!==JSON.stringify(index===0?browser:node))throw new GateError('coverage',`${config} roots differ from the maintained target manifest`);
    const files=compiler(['--listFilesOnly','--pretty','false','--project',config],'coverage').trim().split(/\r?\n/).filter(Boolean);
    if(index===0&&files.some(path=>path.replaceAll('\\','/').includes('/node_modules/@types/node/')))throw new GateError('config','Node ambient declarations entered the browser program');
    for(const file of files)covered.add(localName(file));
  }
  const maintained=maintainedSources(root);
  for(const file of new Set([...baseline,...maintained])){
    if(!covered.has(file)||!existsSync(join(root,file)))throw new GateError('coverage',`Unchecked maintained source: ${file}`);
    if(/^\s*(?:\/\/|\/\*\*?|\*)\s*@ts-(?:nocheck|ignore|expect-error)\b/m.test(readFileSync(join(root,file),'utf8'))){
      throw new GateError('config',`${file} contains a file-level or diagnostic suppression`);
    }
  }
  for(const config of configs)compiler(['--noEmit','--pretty','false','--project',config],'compiler',true);
  console.log(`web-admin strict compiler checks passed (TypeScript ${version}; ${maintained.length} maintained sources)`);
}

try{check();}
catch(error){
  if(error instanceof GateError){console.error(error.message);process.exitCode=error.code;}
  else{console.error('[bootstrap] Type checking could not read its local inputs');process.exitCode=1;}
}
