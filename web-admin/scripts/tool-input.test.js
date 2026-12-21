/** @file Checks verification-tool inputs using synthetic snapshots and an owned loopback server. */
import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {spawn} from "node:child_process";
import {once} from "node:events";
import {fileURLToPath} from "node:url";
import {createInterface} from "node:readline";
import * as support from "./test-support.js";
import {measureOutputReadCosts} from "./measure-output-reads.js";

test("API snapshot input retains endpoint metadata and rejects malformed fields",()=>{
  assert.equal(typeof support.apiSchema,"function","API snapshot reader must validate fields");
  const valid={schema_version:"mvp-1",endpoints:[{name:"loginAdmin",method:"POST",path:"/api/auth/login",authentication:"public",deprecated:false}]};
  assert.deepEqual(support.apiSchema(valid),valid);
  for(const bad of [null,{}, {...valid,endpoints:null},{...valid,endpoints:[null]},
    {...valid,endpoints:[{...valid.endpoints[0],path:9}]},{...valid,endpoints:[{...valid.endpoints[0],deprecated:"true"}]}]){
    assert.throws(()=>support.apiSchema(bad),/API snapshot/);
  }
});

/** @param {unknown} full @param {unknown} page @param {(origin:string)=>Promise<void>} action */
async function outputServer(full,page,action){
  const server=createServer((request,response)=>{
    response.writeHead(200,{"Content-Type":"application/json"});
    response.end(JSON.stringify(request.url?.includes("output-page")?page:full));
  });
  await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",()=>resolve(undefined));});
  const address=server.address();assert(address&&typeof address!=="string");
  try{await action(`http://127.0.0.1:${address.port}`);}
  finally{server.closeAllConnections();await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve(undefined)));}
}
const full=[{agent_id:"agent-a",stream:"stdout",sequence:0,data:"hello"}];
const page={items:[{chunk_key:"1",agent_id:"agent-a",stream:"stdout",sequence:"0",offset_bytes:"0",total_bytes:"5",data:"hello",chunk_complete:true}],
  next_after:"op1.end",has_more:false,caught_up:true,history:"tracked",job_status:"success"};

test("output measurement compares exact rows without returning output or cursors",async()=>{
  await outputServer(full,page,async origin=>{
    const result=await measureOutputReadCosts({origin,jobId:"fixture-job",tokenProvider:()=>"",scheduleMs:[0]});
    assert.equal(result.exactReassembly,true);assert.equal(result.exactRows,1);assert.equal(result.sourceBytes,5);
    assert(!JSON.stringify(result).includes("hello"));assert(!JSON.stringify(result).includes("op1.end"));
  });
});

test("output measurement refuses malformed full rows with a safe boundary error",async()=>{
  await outputServer([{...full[0],data:17}],page,async origin=>{
    await assert.rejects(measureOutputReadCosts({origin,jobId:"fixture-job",tokenProvider:()=>"",scheduleMs:[0]}),/Measurement full output/);
  });
});

test("output measurement refuses malformed page fragments before corpus accounting",async()=>{
  await outputServer(full,{...page,items:[null]},async origin=>{
    await assert.rejects(measureOutputReadCosts({origin,jobId:"fixture-job",tokenProvider:()=>"",scheduleMs:[0]}),/Measurement page fragment/);
  });
});

test("synthetic browser fixture rejects malformed request shapes and remains available",async()=>{
  const child=spawn(process.execPath,[fileURLToPath(new URL('./observation-browser-fixture.js',import.meta.url)),'0'],{stdio:['ignore','pipe','pipe']});
  assert(child.stdout&&child.stderr);child.stderr.resume();
  const lines=createInterface({input:child.stdout});
  const exited=once(child,'exit');
  try{
    const [line]=await once(lines,'line',{signal:AbortSignal.timeout(5000)});
    const match=String(line).match(/http:\/\/127\.0\.0\.1:\d+/);assert(match,"fixture must report its owned loopback URL");
    const origin=match[0];
    /** @param {string} path @param {unknown} body */
    const post=(path,body)=>fetch(origin+path,{method:'POST',headers:{Authorization:'Bearer fixture-admin','Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(2000)});
    for(const body of [null,{selector:17}]){
      const response=await post('/api/selectors/preview',body);assert.equal(response.status,400);
      assert.equal(support.record(await response.json()).error,'fixture_invalid_input');
    }
    const valid=await post('/api/selectors/preview',{selector:'role=web'});assert.equal(valid.status,200);
    assert.equal(support.record(await valid.json()).selected_count,2);
    const metadata=support.record(await (await fetch(origin+'/api/catalog/sources',{headers:{Authorization:'Bearer fixture-admin'},signal:AbortSignal.timeout(2000)})).json());
    assert(Array.isArray(metadata.items));const source=support.record(metadata.items[0]);assert.equal(typeof source.id,'string');
    assert.equal((await post(`/api/catalog/sources/${source.id}/sync`,null)).status,400);
    const badTargets=await post('/api/jobs/catalog-runbook',{job_id:'job-catalog-ui-invalid',source_id:source.id,commit:'a'.repeat(40),path:'runbooks/safe.yaml',checksum:'c'.repeat(64),target_agent_ids:[17]});
    assert.equal(badTargets.status,400);assert.equal(support.record(await badTargets.json()).error,'fixture_invalid_reference');
    assert.equal((await post(`/api/catalog/sources/${source.id}/sync`,{operation_id:'fixture-check'})).status,202);
    const schema=await fetch(origin+'/admin/api.schema.json',{signal:AbortSignal.timeout(2000)});assert.equal(schema.status,200);
    assert.equal(support.apiSchema(await schema.json()).schema_version,'mvp-1');
    const failed=await fetch(origin+'/api/jobs/fixture-failed',{headers:{Authorization:'Bearer fixture-admin'},signal:AbortSignal.timeout(2000)});assert.equal(failed.status,200);
    const failure=support.record(await failed.json());assert.equal(failure.status,'failed');assert.equal(failure.last_error,'fixture_command_failed');
  }finally{
    lines.close();
    if(child.exitCode===null&&child.signalCode===null)child.kill('SIGTERM');
    const force=setTimeout(()=>child.kill('SIGKILL'),2000);
    try{await exited;}finally{clearTimeout(force);}
  }
});
