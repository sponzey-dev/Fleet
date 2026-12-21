/** @file Owned diagnostic reads: active purpose, identity, deadline, polling and late settlements. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deferred, record } from "./test-support.js";
import { createStorageReader } from "../storage-reader.js";

function fixture() {return record(JSON.parse(readFileSync(new URL("../../crates/fleet-protocol/tests/fixtures/storage-agent-v1.json",import.meta.url),"utf8")));}
const settle=async()=>{for(let i=0;i<20;i++)await Promise.resolve();};
/** @param {(signal:AbortSignal,id:string)=>Promise<unknown>} load */
function harness(load) {
  let now=0,sequence=0;
  /** @type {Map<number,{fn:()=>void,ms:number}>} */ const timers=new Map();
  /** @type {AbortSignal[]} */ const signals=[];
  const owner=createStorageReader({scope:"agent",api:{getStorageStatus:async()=>{throw new Error("wrong purpose");},getLatestMetrics:(id,{signal})=>{signals.push(signal);return load(signal,id);}},clock:{now:()=>now,setTimeout(fn,ms){const id=++sequence;timers.set(id,{fn,ms});return id;},clearTimeout(id){assert.equal(typeof id,"number");if(typeof id==="number")timers.delete(id);}}});
  return {owner,signals,timers,setNow(/** @type {number} */value){now=value;},fire(/** @type {number} */ms){const entry=[...timers].find(([,timer])=>timer.ms===ms);assert(entry);timers.delete(entry[0]);entry[1].fn();}};
}
const context={route:"agents",authenticated:true,authGeneration:1,agentId:"agent-1"};

test("purpose/auth/selection changes abort old reads and forbid late publication",async()=>{
  const first=deferred(),second=deferred();let count=0;
  const h=harness(async()=>++count===1?first.promise:second.promise);
  h.owner.setContext(context);const old=h.owner.refresh();await settle();
  h.owner.setContext({...context,agentId:"agent-2"});assert(h.signals[0].aborted);
  const current=h.owner.refresh();await settle();
  second.resolve({agent_id:"agent-2",body:{fleet_storage:fixture()}});await current;
  assert.equal(h.owner.getSnapshot().phase,"ready");
  first.resolve({agent_id:"agent-1",body:{fleet_storage:fixture()}});await old;
  assert.equal(h.owner.getSnapshot().phase,"ready");
  h.owner.setContext({...context,authenticated:false,authGeneration:2});
  assert.equal(h.owner.getSnapshot().phase,"unauthenticated");assert.equal(h.owner.getSnapshot().diagnostic,null);assert.equal(h.timers.size,0);
  h.owner.dispose();
});

test("deadline wins even when a port ignores abort, with bounded polling and cleanup",async()=>{
  const pending=deferred();const h=harness(async()=>pending.promise);
  h.owner.setContext(context);const read=h.owner.refresh();await settle();
  const same=h.owner.refresh();await settle();assert.equal(h.signals.length,1);
  h.setNow(10000);h.fire(10000);await Promise.all([read,same]);
  assert.equal(h.owner.getSnapshot().error,"timed_out");assert(h.signals[0].aborted);
  assert.equal(h.timers.size,1);assert([...h.timers.values()].every(timer=>timer.ms===15000));
  pending.resolve({agent_id:"agent-1",body:{fleet_storage:fixture()}});await settle();assert.equal(h.owner.getSnapshot().phase,"error");
  h.owner.setContext({...context,route:"overview"});assert.equal(h.timers.size,0);
  await h.owner.refresh();assert.equal(h.signals.length,1);
  h.owner.dispose();
});

test("a resumed late response and a mismatched Agent cannot look current",async()=>{
  const pending=deferred();const h=harness(async()=>pending.promise);
  h.owner.setContext(context);const read=h.owner.refresh();await settle();h.setNow(10001);
  pending.resolve({agent_id:"agent-1",body:{fleet_storage:fixture()}});await read;
  assert.equal(h.owner.getSnapshot().error,"timed_out");h.owner.dispose();
  const wrong=harness(async()=>({agent_id:"other",body:{fleet_storage:fixture()}}));
  wrong.owner.setContext(context);await wrong.owner.refresh();assert.equal(wrong.owner.getSnapshot().error,"invalid");assert.equal(wrong.timers.size,0);wrong.owner.dispose();
});

test("active reads poll only their endpoint and missing samples stay empty",async()=>{
  let reads=0;const h=harness(async()=>{reads++;return null;});
  h.owner.setContext(context);await h.owner.refresh();assert.equal(h.owner.getSnapshot().phase,"empty");
  h.setNow(15000);h.fire(15000);await settle();assert.equal(reads,2);
  h.owner.dispose();assert.equal(h.timers.size,0);
});

test("an already queued old poll cannot restart a replacement context",async()=>{
  for(const sameContext of [false,true]) {
  let reads=0;const h=harness(async()=>{reads++;return null;});
  h.owner.setContext(context);await h.owner.refresh();
  const oldPoll=[...h.timers.values()].find(timer=>timer.ms===15000);assert(oldPoll);
  if(!sameContext)h.owner.setContext({...context,agentId:"agent-2"});await h.owner.refresh();
  oldPoll.fn();await settle();assert.equal(reads,2);assert.equal(h.timers.size,1);
  h.owner.dispose();
  }
});
