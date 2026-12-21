/** @file Untrusted storage HTTP data, exact display and semantic read-only markup. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";
import { record } from "./test-support.js";
import { parseStorageDiagnostic, formatStorageBytes, formatStorageGrowth, formatStorageTime } from "../storage-view.js";
import { renderStoragePanel, createStoragePanel } from "../storage-panel.js";

function fixture() {
  return record(JSON.parse(readFileSync(new URL("../../crates/fleet-protocol/tests/fixtures/storage-agent-v1.json", import.meta.url), "utf8")));
}
/** @param {Record<string,unknown>} value @param {number} [index] */
function component(value,index=0) { assert(Array.isArray(value.components)); return record(value.components[index]); }

test("storage view preserves server state and exact large unsigned/signed strings", () => {
  const value=fixture();
  component(value).logical_bytes="18446744073709551615";
  component(value).logical_growth={state:"measured",reason:null,delta_bytes:"-18446744073709551615",elapsed_ms:"15000"};
  const view=parseStorageDiagnostic(value,"agent");
  assert.equal(view.state,"normal","the UI must not independently age or authorize a reported observation");
  assert.equal(view.capacityObservedAtMs,"100000");
  assert.equal(formatStorageBytes(view.components[0].logicalBytes),"18,446,744,073,709,551,615 B");
  assert.equal(formatStorageGrowth(view.components[0].logicalGrowth),"-18,446,744,073,709,551,615 B / 15,000 ms");
  assert.equal(formatStorageBytes(null),"Unknown");
  assert.equal(formatStorageTime("0"),"1970-01-01 00:00:00.000 UTC");
  assert.equal(formatStorageTime("18446744073709551615"),"Time unavailable");
  assert(Object.isFrozen(view)); assert(Object.isFrozen(view.components));
});

test("storage view rejects numeric loss, malformed/extra data and wrong purpose", () => {
  for (const change of [
    (/** @type {Record<string,unknown>} */v)=>{v.sequence=1;},
    (/** @type {Record<string,unknown>} */v)=>{v.sequence="01";},
    (/** @type {Record<string,unknown>} */v)=>{component(v).logical_bytes="18446744073709551616";},
    (/** @type {Record<string,unknown>} */v)=>{component(v).logical_growth={state:"measured",reason:null,delta_bytes:"-0",elapsed_ms:"1"};},
    (/** @type {Record<string,unknown>} */v)=>{v.private_path="private-marker";},
    (/** @type {Record<string,unknown>} */v)=>{component(v).completeness="partial";},
  ]) {
    const value=fixture();change(value);
    assert.throws(()=>parseStorageDiagnostic(value,"agent"),error=>error instanceof Error&&!error.message.includes("private-marker"));
  }
  assert.throws(()=>parseStorageDiagnostic(fixture(),"controller"));
});

test("storage panel is semantic, read-only, purpose scoped and safe for text", () => {
  const view=parseStorageDiagnostic(fixture(),"agent");
  const html=renderStoragePanel({phase:"ready",diagnostic:view,error:null},{scope:"agent",title:'Agent <img src=x onerror="bad"> storage',expanded:true});
  const document=new JSDOM(html).window.document;
  assert.equal(document.querySelector("img"),null);
  assert(document.querySelector("h3")?.textContent?.includes("<img"));
  assert.equal(document.querySelector(".storage-state")?.getAttribute("data-state"),"normal");
  assert(document.querySelector("details")?.open);
  assert(document.querySelector("summary"));
  assert(document.querySelector("table caption")?.textContent?.includes("Fleet"));
  assert.equal(document.querySelectorAll("tbody th[scope=row]").length,3);
  assert.equal(document.querySelectorAll("input,select,button,form").length,0);
  assert(document.body.textContent?.includes("Logical report journal"));
  assert(document.body.textContent?.includes("Physical storage"));
  assert(!document.body.textContent?.includes("offline"));
});

test("loading/auth/error states do not invent zero or healthy readings", () => {
  for (const phase of /** @type {const} */(["idle","unauthenticated","loading","error"])) {
    const document=new JSDOM(renderStoragePanel({phase,diagnostic:null,error:phase==="error"?"unavailable":null},{scope:"controller",title:"Controller storage"})).window.document;
    assert(!document.body.textContent?.includes("0 B"));
    assert.equal(document.querySelector("[data-state=normal]"),null);
    assert(document.body.textContent?.trim());
  }
});

test("partial usage and unsupported Agent data remain distinct from physical state", () => {
  const value=fixture();value.completeness="partial";
  const file=component(value);file.completeness="partial";file.logical_bytes=null;file.allocated_bytes=null;file.issue="budget_exceeded";
  for(const key of ["logical_growth","allocated_growth"])file[key]={state:"unknown",reason:"incomplete",delta_bytes:null,elapsed_ms:null};
  let view=parseStorageDiagnostic(value,"agent");
  assert.equal(view.state,"normal");assert.equal(view.completeness,"partial");assert.equal(view.components[0].logicalBytes,null);
  value.profile=null;value.state="unknown";value.reason="unsupported";value.policy=null;value.sequence=null;value.volumes=[];value.logical_journal=null;
  value.usage_freshness="unknown";
  for(const key of ["capacity_observed_at_ms","usage_observed_at_ms","capacity_elapsed_ms","usage_elapsed_ms"])value[key]=null;
  assert(Array.isArray(value.locations));for(const item of value.locations){const location=record(item);location.volume_id=null;location.issue="unavailable";}
  assert(Array.isArray(value.components));for(const item of value.components){const file=record(item);for(const key of ["present","logical_bytes","allocated_bytes","entries_observed"])file[key]=null;file.completeness="partial";file.issue="unavailable";for(const key of ["logical_growth","allocated_growth"])file[key]={state:"unknown",reason:"incomplete",delta_bytes:null,elapsed_ms:null};}
  view=parseStorageDiagnostic(value,"agent");
  assert.equal(view.profile,null);assert.equal(view.state,"unknown");
  const document=new JSDOM(renderStoragePanel({phase:"ready",diagnostic:view,error:null},{scope:"agent",title:"Agent storage"})).window.document;
  assert.equal(document.querySelector(".storage-state")?.textContent,"Unknown");
  assert(!document.body.textContent?.includes("0 B"));
  assert(document.body.textContent?.includes("unsupported"));
});

test("panel updates preserve details and current focus without stealing other controls", () => {
  const dom=new JSDOM('<button id="other">Other</button><div id="host"></div>',{pretendToBeVisual:true});
  const document=dom.window.document,host=document.querySelector("div"),other=document.querySelector("button");assert(host&&other);
  const panel=createStoragePanel(host,{scope:"agent",title:"Agent storage"}),view=parseStorageDiagnostic(fixture(),"agent");
  panel.update({phase:"ready",diagnostic:view,error:null});
  let details=host.querySelector("details"),summary=host.querySelector("summary");assert(details&&summary);details.open=true;summary.focus();
  panel.update({phase:"loading",diagnostic:view,error:null});
  details=host.querySelector("details");summary=host.querySelector("summary");assert(details&&summary);
  assert(details.open);assert.equal(document.activeElement,summary);
  other.focus();panel.update({phase:"ready",diagnostic:view,error:null});assert.equal(document.activeElement,other);
  panel.update({phase:"unauthenticated",diagnostic:null,error:null});assert(!host.textContent?.includes("900 B"));
  panel.update({phase:"ready",diagnostic:view,error:null});assert(!host.querySelector("details")?.open);
  panel.dispose();dom.window.close();
});

test("periodic panel updates preserve the focused scrolling table and its reading position", () => {
  const dom=new JSDOM('<div id="host"></div>',{pretendToBeVisual:true});
  const host=dom.window.document.querySelector("div");assert(host);
  const panel=createStoragePanel(host,{scope:"agent",title:"Agent storage"}),view=parseStorageDiagnostic(fixture(),"agent");
  panel.update({phase:"ready",diagnostic:view,error:null});
  const details=host.querySelector("details"),table=host.querySelector(".storage-table-scroll");
  assert(details&&table instanceof dom.window.HTMLElement);details.open=true;table.focus();table.scrollLeft=100;
  panel.update({phase:"loading",diagnostic:view,error:null});
  const updated=host.querySelector(".storage-table-scroll");assert(updated);
  assert.equal(dom.window.document.activeElement,updated,"a background read must not remove keyboard focus");
  assert.equal(updated.scrollLeft,100,"a background read must preserve the column being read");
  assert(host.querySelector("details")?.open);
  panel.dispose();dom.window.close();
});
