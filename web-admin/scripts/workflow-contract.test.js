/** @file Checks this repository's deliberately simple workflow format and fail-closed quality dependency; no hosted execution. */
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {record} from './test-support.js';

const repo=dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const qualityPath=join(repo,'.github/workflows/admin-quality.yml');
const releasePath=join(repo,'.github/workflows/npm-release.yml');
const commands=['node --version','npm ci --workspace web-admin --force --ignore-scripts','npm run typecheck --workspace web-admin','npm test --workspace web-admin','npm run build --workspace web-admin'];

/** Extracts a unique mapping block in the repository's block-indented workflow format.
 * This is a focused format contract, not a general YAML parser or Actions emulator.
 * @param {string} source @param {string} key @param {number} [indent]
 */
function block(source,key,indent=0){
  const lines=source.split(/\r?\n/),prefix=' '.repeat(indent)+key+':';
  const positions=lines.flatMap((line,i)=>line.startsWith(prefix)?[i]:[]);
  assert.equal(positions.length,1,`Expected unique ${key} mapping`);
  const start=positions[0];let end=start+1;
  while(end<lines.length&&(!lines[end].trim()||lines[end].search(/\S/)>indent))end++;
  return lines.slice(start,end).join('\n');
}
/** @param {string} source @param {number} indent */
function keys(source,indent){
  const pattern=new RegExp(`^ {${indent}}([A-Za-z][\\w-]*):`,'gm');
  const result=[...source.matchAll(pattern)].map(m=>m[1]);
  assert.equal(new Set(result).size,result.length,'Duplicate mapping keys are not allowed');return result.sort();
}
/** @param {string} quality @param {string} release */
function verify(quality,release){
  assert.deepEqual(keys(quality,0),['jobs','name','on','permissions']);
  assert.deepEqual(block(quality,'on').split('\n').map(s=>s.trim()).filter(Boolean),['on:','pull_request:','workflow_call:'],'unfiltered PR and reusable entrypoints are required');
  assert.equal(block(quality,'permissions').trim(),'permissions:\n  contents: read','quality permissions must be read-only');
  assert(!/pull_request_target|secrets|id-token|continue-on-error|^\s+if:|working-directory:|^\s+env:/m.test(quality),'quality must not bypass or elevate checks');
  assert.deepEqual(keys(block(quality,'jobs'),2),['quality']);
  const job=block(quality,'quality',2);
  assert.deepEqual(keys(job,4),['name','runs-on','steps','timeout-minutes']);
  assert.match(job,/^    runs-on: ubuntu-24\.04$/m);assert.match(job,/^    timeout-minutes: 15$/m);
  assert.deepEqual([...job.matchAll(/^\s+uses: (.+)$/gm)].map(m=>m[1]),['actions/checkout@v6','actions/setup-node@v6']);
  assert.match(job,/persist-credentials: false/);assert.match(job,/package-manager-cache: false/);
  assert.match(job,/node-version: "\^24\.15\.0"/,'Node range must satisfy locked jsdom engines');
  assert.deepEqual([...job.matchAll(/^\s+run: (.+)$/gm)].map(m=>m[1]),commands,'locked install, compiler/API, tests and build must run in order');
  assert.equal(block(release,'permissions').trim(),'permissions:\n  contents: read');
  const caller=block(release,'admin-quality',2);
  assert.deepEqual(keys(caller,4),['name','needs','permissions','uses']);
  assert.match(caller,/^    needs: validate$/m);assert.match(caller,/^    uses: \.\/\.github\/workflows\/admin-quality\.yml$/m);
  assert.equal(block(caller,'permissions',4).trim(),'permissions:\n      contents: read');
  const publish=block(release,'publish',2);
  assert(!/^    (?:if|continue-on-error):/m.test(publish),'publish must retain the default all-success prerequisite');
  const needs=[...block(publish,'needs',4).matchAll(/^\s+- ([\w-]+)$/gm)].map(m=>m[1]);
  assert.equal(new Set(needs).size,needs.length);
  for(const dependency of ['validate','catalog-performance','build-platform','admin-quality'])assert(needs.includes(dependency),`publish must require ${dependency}`);
  const jobs=keys(block(release,'jobs'),2);for(const dependency of needs)assert(jobs.includes(dependency),'all prerequisite jobs must exist');
  assert.equal((release.match(/id-token: write/g)||[]).length,1);assert.match(block(publish,'permissions',4),/id-token: write/);
  assert(!release.includes('secrets.NPM_TOKEN')&&!release.includes('NODE_AUTH_TOKEN'));
}
function sources(){assert(existsSync(qualityPath),'read-only Admin quality workflow must exist');return{quality:readFileSync(qualityPath,'utf8'),release:readFileSync(releasePath,'utf8')};}

test('PR and reusable Admin quality preserve engine, privilege and stage boundaries',()=>{
  const {quality,release}=sources();verify(quality,release);
  const jsdom=record(JSON.parse(readFileSync(join(repo,'node_modules/jsdom/package.json'),'utf8')));
  const engine=record(jsdom.engines).node;assert(typeof engine==='string'&&engine.includes('^24.15.0'));
});
test('quality contracts reject conditional, privileged, filtered and incomplete alternatives',()=>{
  const {quality,release}=sources();verify(quality,release);
  for(const changed of [quality.replace('contents: read','contents: write'),quality.replace('pull_request:','pull_request_target:'),
    quality.replace('pull_request:','pull_request:\n    paths: [web-admin/**]'),quality.replace('runs-on: ubuntu-24.04','runs-on: self-hosted'),
    quality.replace('    steps:','    if: always()\n    steps:'),quality.replace('    steps:','    continue-on-error: true\n    steps:'),
    quality.replace('"^24.15.0"','"24.0.0"'),quality.replace('run: npm run typecheck --workspace web-admin','run: npm run typecheck:api --workspace web-admin')]){
    assert.throws(()=>verify(changed,release));
  }
});
test('publish contracts reject a missing quality edge or failure/skip/cancel bypass',()=>{
  const {quality,release}=sources();verify(quality,release);
  for(const changed of [release.replace('      - admin-quality\n',''),release.replace('  publish:\n','  publish:\n    if: always()\n'),
    release.replace('  publish:\n','  publish:\n    continue-on-error: true\n'),release.replace('    needs: validate\n    uses: ./.github/workflows/admin-quality.yml','    needs: validate\n    if: always()\n    uses: ./.github/workflows/admin-quality.yml')]){
    assert.throws(()=>verify(quality,changed));
  }
});
