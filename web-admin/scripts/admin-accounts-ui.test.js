/** @file Real HTML/event/FormData integration with simulated HTTP; never controls a browser or creates live credentials. */
import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {JSDOM,VirtualConsole} from "jsdom";
import {renderApprovals,requireAdminElement} from "../app.js";
import {deferred,record,requestBody} from "./test-support.js";
const html=readFileSync(new URL("../index.html",import.meta.url),"utf8");
const css=readFileSync(new URL("../styles.css",import.meta.url),"utf8");
const settle=async()=>{for(let n=0;n<100;n++)await Promise.resolve();};

test("Admin DOM reads validate HTML kinds and distinguish required from optional elements",async()=>{
  const app=await import("../app.js");
  assert.equal(typeof app.findAdminElement,"function");
  assert.equal(typeof app.requireAdminElement,"function");
  const dom=new JSDOM('<input id="field" value="fixture"><button id="button"></button>');
  try{
    const root=dom.window.document;
    const field=app.findAdminElement("input","#field",root);assert(field);
    assert.equal(field.value,"fixture");
    assert.equal(app.findAdminElement("input","#absent",root),null);
    assert.throws(()=>app.requireAdminElement("input","#absent",root),/Required Admin element is missing/);
    assert.throws(()=>app.findAdminElement("input","#button",root),/Unexpected Admin element kind/);
    const svgInput=root.createElementNS("http://www.w3.org/2000/svg","input");svgInput.id="foreign-input";root.body.append(svgInput);
    assert.throws(()=>app.findAdminElement("input","#foreign-input",root),/Unexpected Admin element kind/);
    assert.equal(app.requireAdminElement("button","#button",root).tagName,"BUTTON");
  }finally{dom.window.close();}
});

test("Run invalidates confirmation and ignores late previews when a label changes", async () => {
  const pending = deferred();
  const preview = { matched_count: 1, selected_count: 1, agents: [{ agent_id: "agent-a", selected_for_dispatch: true }] };
  const h = await fixture({responses: {"/api/selectors/preview": () => pending.promise}});
  try {
    await h.login();
    h.window.location.hash = "#run";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    const form = requireAdminElement("form", "#run-command-form", h.document);
    const mode = requireAdminElement("select", "#command-target-mode", form);
    mode.value = "selector";
    mode.dispatchEvent(new h.window.Event("change"));
    const selector = requireAdminElement("input", "#command-selector", form);
    const confirm = requireAdminElement("input", '[name="confirm-risk"]', form);
    selector.value = "role=a";
    confirm.checked = true;
    form.dispatchEvent(new h.window.SubmitEvent("submit", {cancelable:true}));
    await settle();
    selector.value = "role=b";
    selector.dispatchEvent(new h.window.Event("input"));
    pending.resolve(preview);
    await settle();
    assert.equal(confirm.checked, false);
    assert.doesNotMatch(form.textContent, /agent-a/);
    form.dispatchEvent(new h.window.SubmitEvent("submit", {cancelable:true}));
    await settle();
    assert(!h.calls.some(c => c.path === "/api/jobs/command"));
  } finally { pending.resolve(preview); await h.close(); }
});

test("Direct Runbook requires an explicit target independent of Agents and rejects stale previews", async () => {
  const a = {id:"agent-a", name:"Web"}, b = {id:"agent-b", name:"Web"};
  let agents = [a,b];
  const pending = deferred();
  const preview = {matched_count:1, selected_count:1, agents:[{agent_id:a.id, selected_for_dispatch:true}]};
  const h = await fixture({responses:{
    "/api/agents": () => agents,
    "/api/selectors/preview": () => pending.promise,
    "/api/jobs/runbook": (/** @type {import('../types/api.js').ClientRequestInit} */ options) =>
      ({job_id:record(requestBody(options)).job_id,status:"queued",target_count:1}),
  }});
  try {
    await h.login();
    h.window.location.hash = "#runbooks";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const form = requireAdminElement("form", "#runbook-form", h.document);
    const confirm = requireAdminElement("input", '[name="confirm-risk"]', form);
    const submit = async () => {
      form.dispatchEvent(new h.window.SubmitEvent("submit", {cancelable:true}));
      await settle();
    };
    const jobs = () => h.calls.filter(c => c.path === "/api/jobs/runbook").map(c => record(requestBody(c.options)));
    confirm.checked = true;
    await submit();
    assert.equal(jobs().length, 0);
    const picker = requireAdminElement("select", "#runbook-agent", form);
    const change = (/** @type {HTMLSelectElement} */ field, /** @type {string} */ value) => {
      field.value = value;
      field.dispatchEvent(new h.window.Event("change"));
    };
    change(picker, a.id);
    confirm.checked = true;
    change(picker, b.id);
    assert.equal(confirm.checked, false);
    await submit();
    assert.equal(jobs().length, 0);
    confirm.checked = true;
    agents = [b,a];
    requireAdminElement("button", "#refresh-controller", h.document).click();
    await settle();
    assert.equal(picker.value, b.id);
    await submit();
    assert.deepEqual(jobs().map(job => job.target_agent_ids), [[b.id]]);
    agents = [a];
    requireAdminElement("button", "#refresh-controller", h.document).click();
    await settle();
    assert.equal(picker.value, "");
    assert.equal(confirm.checked, false);
    change(requireAdminElement("select", "#runbook-target-mode", form), "selector");
    const selector = requireAdminElement("input", "#runbook-selector", form);
    selector.value = "role=a";
    confirm.checked = true;
    await submit();
    selector.value = "role=b";
    selector.dispatchEvent(new h.window.Event("input"));
    pending.resolve(preview);
    await settle();
    assert.equal(confirm.checked, false);
    assert.doesNotMatch(requireAdminElement("div", "#runbook-target-preview", form).textContent, /agent-a/);
    assert.equal(jobs().length, 1);
  } finally { pending.resolve(preview); await h.close(); }
});
let fixtureId=0;
/** @param {{role?:import('../types/api.js').AdminRole,restored?:boolean,loginStatus?:number,displayName?:string,responses?:Record<string,unknown>,withoutObservation?:boolean,audit?:(url:URL)=>unknown}} [options] */
async function fixture({role="owner",restored=false,loginStatus=200,displayName="Fixture owner",responses={},withoutObservation=false,audit}={}) {
  /** @type {string[]} */ const errors=[];
  const console=new VirtualConsole();console.on("jsdomError",error=>{assert("type" in error&&typeof error.type==="string");errors.push(error.type);});
  const markup=withoutObservation?html.replace('id="job-output"','id="omitted-job-output"'):html;
  const dom=new JSDOM(markup,{url:"https://fleet.test/admin/#settings",pretendToBeVisual:true,virtualConsole:console});
  const {window}=dom,document=window.document;
  const style=document.createElement("style");style.textContent=css;document.head.append(style);
  /** @type {{path:string,options:import('../types/api.js').ClientRequestInit}[]} */ const calls=[];
  /** @type {Map<number,{fn:()=>void,ms:number}>} */ const timers=new Map();
  let nextTimer=0,tokenCreated=false;
  /** @type {import('../types/accounts.js').AccountUser} */
  const user={id:"usr_fixture_A",username:"fixture_owner",display_name:displayName,role,status:"active"};
  const users=[user];
  const session={user,expires_at:Math.floor(Date.now()/1000)+28800,csrf_token:"fixture-private-csrf"};
  /** @param {number} status @param {unknown} body */
  const response=(status,body)=>({ok:status>=200&&status<300,status,headers:new Headers(),json:async()=>structuredClone(body)});
  /** @param {string} path @param {import('../types/api.js').ClientRequestInit} [options] */
  const fetch=async(path,options={})=>{
    calls.push({path,options});const url=new URL(path,"https://fleet.test"),method=options.method||"GET";
    if(Object.hasOwn(responses,url.pathname)){
      const value=responses[url.pathname];
      return response(200,typeof value==="function"?await value(options):value);
    }
    if(url.pathname==="/api/auth/status")return response(200,{mode:"personal"});
    if(url.pathname==="/api/auth/session")return response(restored?200:401,restored?session:{});
    if(url.pathname==="/api/auth/login")return response(loginStatus,loginStatus===200?session:{});
    if(url.pathname==="/api/auth/logout")return response(204,null);
    if(url.pathname==="/api/auth/tokens"&&method==="POST"){tokenCreated=true;return response(201,{token:{id:"crd_fixture",secret:"fixture-once-secret",expires_at:session.expires_at+2592000}});}
    if(url.pathname==="/api/auth/tokens")return response(200,{items:tokenCreated?[{id:"crd_fixture",label:null,created_at:1,expires_at:2592000,active:true}]:[],next_cursor:null});
    if(url.pathname==="/api/auth/password")return response(204,null);
    if(url.pathname==="/api/admin/users"&&method==="POST"){
      const body=record(requestBody(options));assert.deepEqual(Object.keys(body).sort(),["current_password","display_name","role","username"]);
      assert(typeof body.username==="string"&&typeof body.display_name==="string");
      assert(body.role==="owner"||body.role==="admin"||body.role==="operator"||body.role==="viewer");
      /** @type {import('../types/accounts.js').AccountUser} */
      const created={id:"usr_fixture_B",username:body.username,display_name:body.display_name,role:body.role,status:"pending_setup"};users.push(created);
      return response(201,{user:created,setup:{code:"fixture-once-setup",expires_at:session.expires_at}});
    }
    if(url.pathname==="/api/admin/users")return response(200,{items:users,next_cursor:null});
    if(url.pathname==="/api/admin/users/usr_fixture_B"&&method==="PATCH"){
      const body=record(requestBody(options));assert.equal(body.current_password,"fixture-private-password");
      const target=users.find(value=>value.id==="usr_fixture_B");
      assert(target,"the edit fixture requires the previously created account");
      if(body.disable)target.status="disabled";else{
        assert(typeof body.display_name==="string");
        assert(body.role==="owner"||body.role==="admin"||body.role==="operator"||body.role==="viewer");
        target.display_name=body.display_name;target.role=body.role;
      }
      return response(200,{user:target});
    }
    if(url.pathname==="/api/admin/users/usr_fixture_B/password-reset")return response(201,{reset:{code:"fixture-once-reset",expires_at:session.expires_at}});
    if(url.pathname==="/api/catalog/sources")return response(200,{items:[],next_after:null});
    if(url.pathname==="/api/audit/export")return response(200,audit ? await audit(url) : {items:[],next_cursor:null});
    if(url.pathname==="/api/controller/signing-rotation/status")return response(200,{});
    if(["/api/agents","/api/jobs","/api/approvals","/api/policies","/api/remediations","/api/enrollment-tokens"].includes(url.pathname))return response(200,[]);
    if(/^\/api\/jobs\/[^/]+$/.test(url.pathname))return response(404,{});
    throw new Error("Unexpected simulated route.");
  };
  /** @param {()=>void} fn @param {number} ms */
  const fixtureSetTimeout=(fn,ms)=>{timers.set(++nextTimer,{fn,ms});return nextTimer;};
  /** @param {number} id */
  const fixtureClearTimeout=id=>timers.delete(id);
  const replacements={document,location:window.location,FormData:window.FormData,fetch,
    addEventListener:window.addEventListener.bind(window),
    setTimeout:fixtureSetTimeout,clearTimeout:fixtureClearTimeout,
    confirm:()=>true,navigator:{clipboard:{writeText:async()=>{}}}};
  const original=Object.fromEntries(Object.keys(replacements).map(key=>[key,Object.getOwnPropertyDescriptor(globalThis,key)]));
  for(const [key,value]of Object.entries(replacements))Object.defineProperty(globalThis,key,{value,writable:true,configurable:true});
  const close=async()=>{
    window.dispatchEvent(new window.Event("pagehide"));await settle();window.close();
    for(const [key,descriptor]of Object.entries(original)){if(descriptor)Object.defineProperty(globalThis,key,descriptor);else Reflect.deleteProperty(globalThis,key);}
    assert.equal(timers.size,0,"all account deadlines and session expiry must be released");
  };
  try{await import("../app.js?account-fixture="+(++fixtureId));await settle();}
  catch(error){await close();throw error;}
  return {window,document,calls,errors,close,
    async login(){
      requireAdminElement("input", "#login-username", document).value="fixture_owner";
      requireAdminElement("input", "#login-password", document).value="fixture-private-password";
      requireAdminElement("form", "#personal-login-form", document).dispatchEvent(new window.SubmitEvent("submit",{cancelable:true,submitter:requireAdminElement("button", "#personal-login-form button", document)}));
      assert.equal(requireAdminElement("input", "#login-password", document).value,"","password is cleared before the network effect settles");
      await settle();
    }};
}

test("Jobs filters the loaded history by ID across refresh and clears it when the session ends", async () => {
  const first = { id: "job-review-alpha", status: "success" };
  const second = { id: "job-review-beta", status: "success" };
  const other = { id: "job-other", status: "success", command_args: ["review"] };
  const pending = deferred();
  let jobs = [second, other, first];
  let delayRefresh = false;
  const h = await fixture({ responses: {
    "/api/jobs": () => delayRefresh ? pending.promise : jobs,
    "/api/approvals": [{ id: "approve-other", job_id: other.id }],
  } });
  try {
    await h.login();
    h.window.location.hash = "#run";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const input = requireAdminElement("input", "#job-id-filter", h.document);
    const list = requireAdminElement("div", "#jobs-list", h.document);
    const rowIds = () => Array.from(list.querySelectorAll("[data-job-id]"), row => row.getAttribute("data-job-id"));
    /** @param {string} value */
    const filter = (value) => {
      input.value = value;
      input.dispatchEvent(new h.window.Event("input", { bubbles: true }));
    };
    const refresh = requireAdminElement("button", "#refresh-controller", h.document);
    assert.deepEqual(rowIds(), [second.id, other.id, first.id]);
    const initialCalls = h.calls.length;
    filter("review");
    assert.deepEqual(rowIds(), [second.id, first.id]);
    assert(h.document.querySelector('[data-approve-approval-id="approve-other"]'));
    filter("review-alpha");
    assert.deepEqual(rowIds(), [first.id]);
    filter("missing");
    assert.deepEqual(rowIds(), []);
    assert.match(requireAdminElement("p", "#job-filter-status", h.document).textContent, /No matching Job IDs in the loaded history/);
    filter("");
    assert.deepEqual(rowIds(), [second.id, other.id, first.id]);
    assert.equal(h.calls.length, initialCalls, "editing the filter does not open a Job or send requests");
    filter("review");
    jobs = [other, first];
    refresh.click();
    await settle();
    assert.equal(input.value, "review");
    assert.deepEqual(rowIds(), [first.id]);

    delayRefresh = true;
    const beforeRefresh = h.calls.length;
    refresh.click();
    await settle();
    assert(h.calls.slice(beforeRefresh).some(call => call.path === "/api/jobs"));
    requireAdminElement("button", "#logout-admin", h.document).click();
    await settle();
    pending.resolve([second]);
    await settle();
    assert.equal(input.value, "");
    assert.deepEqual(rowIds(), []);
    filter("review");
    assert.deepEqual(rowIds(), []);
    assert.deepEqual(h.errors, []);
  } finally {
    pending.resolve([]);
    await h.close();
  }
});

test("Policy and remediation keyboard selection keeps focus and discards unrelated drafts", async () => {
  const h = await fixture({restored:true, responses:{
    "/api/policies":[{id:"policy-a"}, {id:"policy-b"}],
    "/api/remediations":[{id:"r1",job_id:"job-one"}, {id:"r2"}],
  }});
  try {
    /** @param {string} selector */
    const select = selector => {
      const button = requireAdminElement("button", selector, h.document);
      button.focus();
      button.click();
      return h.document.activeElement === button && button.classList.contains("selected");
    };
    h.window.location.hash = "#policies";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    const policyFocus = select('[data-policy-id="policy-b"]');
    h.window.location.hash = "#remediations";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    select('[data-remediation-id="r1"]');
    const job = requireAdminElement("input","#remediation-job-id",h.document);
    const approval = requireAdminElement("input","#remediation-approval-id",h.document);
    const document = requireAdminElement("textarea","#remediation-runbook-document",h.document);
    assert.equal(job.value,"job-one");
    approval.value="approval-one";
    document.value="first draft";
    const remediationFocus = select('[data-remediation-id="r2"]');
    assert.deepEqual([policyFocus, remediationFocus, job.value, approval.value, document.value], [true,true,"","",""]);
  } finally { await h.close(); }
});

test("Policy actions identify both IDs, respect roles and clear prior Agent reports on selection", async () => {
  const pending = deferred();
  for (const role of /** @type {const} */ (["owner", "operator", "viewer"])) {
    const h = await fixture({role, restored:true, responses:{
      "/api/agents":[{id:"a"}, {id:"b"}],
      "/api/policies":[{id:"p1"}],
      "/api/agents/a/drift/latest":{policy_name:"old-report",status:"drifted"},
      "/api/agents/b/drift/latest":()=>pending.promise,
    }});
    try {
      const target = () => h.document.getElementById("policy-target")?.textContent || "";
      assert.match(target(), /Agent a\b/);
      assert.match(target(), /Policy p1\b/);
      for (const id of ["#assign-policy", "#schedule-policy", "#policy-form button"]) {
        assert.equal(requireAdminElement("button", id, h.document).disabled, role !== "owner");
      }
      assert.match(requireAdminElement("div","#drift-panel",h.document).textContent, /old-report/);
      requireAdminElement("button", '[data-agent-id="b"]', h.document).click();
      assert.match(target(), /Agent b\b/);
      assert.doesNotMatch(requireAdminElement("div","#drift-panel",h.document).textContent, /old-report/);
    } finally { pending.resolve(null); await h.close(); }
  }
});

test("Approval decisions are exclusive across refresh and cannot publish after logout", async () => {
  const pending = deferred();
  const approval = { id: "review", job_id: "job-one", status: "pending" };
  const h = await fixture({ restored:true, responses:{
    "/api/approvals":[approval],
    "/api/approvals/review/approve":()=>pending.promise,
    "/api/approvals/review/reject":()=>pending.promise,
  }});
  try {
    /** @param {string} selector */
    const button = selector => requireAdminElement("button", selector, h.document);
    button("[data-approve-approval-id]").click();
    button("[data-reject-approval-id]").click();
    button("#refresh-controller").click();
    await settle();
    button("[data-approve-approval-id]").click();
    await settle();
    assert.equal(h.calls.filter(call => call.path.includes("/approvals/review/")).length, 1);
    assert(button("[data-reject-approval-id]").disabled);
    button("#logout-admin").click();
    await settle();
    pending.resolve({...approval,status:"approved"});
    await settle();
    assert.doesNotMatch(h.document.querySelector("#status")?.textContent || "", /Approved review/);
  } finally { await h.close(); }
});

test("Logout clears protected results, enrollment and telemetry before another login", async () => {
  const h = await fixture({restored:true});
  try {
    const panels = ["runbook-result", "remediation-result", "created-enrollment-token", "agent-logs", "facts-panel", "drift-history"];
    for (const id of panels) {
      const panel = h.document.getElementById(id);
      assert(panel);
      panel.textContent = "previous-account";
    }
    requireAdminElement("button", "#logout-admin", h.document).click();
    await settle();
    for (const id of panels) assert.doesNotMatch(h.document.getElementById(id)?.textContent || "", /previous-account/, id);
  } finally { await h.close(); }
});

test("approval rows show the exact Job's target and argument boundaries after Job order changes or a Job is missing", () => {
  const approvals = [
    { id: "approval-A", job_id: "job-A" },
    { id: "approval-B", job_id: "job-B" },
  ];
  const first = {
    id: "job-A", command_program: "/usr/bin/printf", command_args: [],
    target_count: 1, target_agent_ids: ["agent-A"],
  };
  const second = {
    id: "job-B", command_program: "/bin/printf",
    command_args: ["", "two words", "two", "words", "<img src=x>"],
    target_count: 1, target_agent_ids: ["agent-B"],
  };
  const dom = new JSDOM();
  try {
    const list = dom.window.document.body;
    for (const jobs of [[first, second], [second, first]]) {
      list.innerHTML = renderApprovals(approvals, jobs);
      const [firstRow, secondRow] = list.querySelectorAll(".approval-row");
      assert.match(firstRow.textContent, /agent-A/);
      assert.match(firstRow.textContent, /\/usr\/bin\/printf/);
      assert.match(firstRow.textContent, /No arguments/);
      assert.match(secondRow.textContent, /agent-B/);
      assert.deepEqual(
        Array.from(secondRow.querySelectorAll("ol code"), (value) => JSON.parse(value.textContent)),
        second.command_args,
      );
      assert.equal(secondRow.querySelector("img"), null);
      const approve = secondRow.querySelector('button[data-approve-approval-id="approval-B"]');
      assert.equal(approve?.getAttribute("aria-label"), "Approve job-B");
    }
    list.innerHTML = renderApprovals(approvals, [second]);
    const [missing, present] = list.querySelectorAll(".approval-row");
    assert.match(missing.textContent, /Job details unavailable/);
    assert.doesNotMatch(missing.textContent, /agent-B|0 target/);
    assert.match(present.textContent, /agent-B/);
  } finally {
    dom.window.close();
  }
});

test("the real login DOM binds labels, clears proof and hides legacy authentication after personal login",async()=>{
  const h=await fixture();
  try{
    const labels=requireAdminElement("input", "#login-username", h.document).labels;assert(labels);
    assert.equal(labels[0].textContent,"Username");
    assert.equal(requireAdminElement("input", "#login-password", h.document).type,"password");
    await h.login();
    assert.equal(requireAdminElement("section", "#personal-login", h.document).hidden,true);
    assert.equal(h.window.getComputedStyle(requireAdminElement("form", "#admin-auth", h.document)).display,"none","hidden legacy token form must not override the personal header");
    assert(requireAdminElement("a", "#current-admin-user", h.document).textContent.includes("Fixture owner"));
    assert(h.calls.some(c=>c.path.startsWith("/api/admin/users")));
    assert.equal(h.window.localStorage.length,0);assert.equal(h.window.sessionStorage.length,0);
    assert(!h.document.documentElement.outerHTML.includes("fixture-private-password"));
    assert(!h.document.documentElement.outerHTML.includes("fixture-private-csrf"));
  }finally{await h.close();}
});
test("a restored personal session loads actual account metadata at Settings without renewing or reposting login",async()=>{
  const h=await fixture({restored:true});
  try{
    assert(requireAdminElement("a", "#current-admin-user", h.document).textContent.includes("Fixture owner"));
    assert(h.calls.some(c=>c.path.startsWith("/api/admin/users")),"restored owner must load the existing accounts");
    assert(h.calls.some(c=>c.path.startsWith("/api/auth/tokens")),"restored person must load own token metadata");
    assert.equal(h.calls.filter(c=>c.path==="/api/auth/login").length,0);
    assert(requireAdminElement("div", "#admin-users-list", h.document).textContent.includes("Fixture owner"));
  }finally{await h.close();}
});
test("legacy authentication survives route changes and clears protected views at token replacement",async()=>{
  const observed={id:"legacy-job",status:"running",target_agents:[]};
  const h=await fixture({responses:{
    "/api/auth/status":{mode:"legacy"},"/api/jobs":[observed],
    "/api/jobs/legacy-job":observed,
    "/api/jobs/legacy-job/output-page":{items:[],next_after:"op1.legacy",has_more:false,caught_up:true,history:"tracked",job_status:"running"},
  }});
  try{
    const input=requireAdminElement("input","#admin-token",h.document);
    const form=requireAdminElement("form","#admin-auth",h.document);
    input.value="fixture-legacy-a";
    form.dispatchEvent(new h.window.SubmitEvent("submit",{cancelable:true}));await settle();
    requireAdminElement("button",'[data-job-id="legacy-job"]',h.document).click();await settle();
    for(const route of ["#runbooks","#run","#settings"]){
      h.window.location.hash=route;
      h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));await settle();
      assert.equal(input.value,"fixture-legacy-a","route rendering must not invalidate the current legacy credential");
      assert(requireAdminElement("div","#jobs-list",h.document).textContent.includes("legacy-job"));
    }
    const detail=requireAdminElement("pre","#facts-panel",h.document);
    const oldList=requireAdminElement("div","#agents-list",h.document);
    oldList.textContent="previous credential inventory";
    input.value="fixture-legacy-b";
    input.dispatchEvent(new h.window.Event("input",{bubbles:true}));
    assert.equal(input.value,"fixture-legacy-b","invalidating the previous token must preserve the replacement being entered");
    assert(!oldList.textContent.includes("previous credential inventory"),"clear old protected data immediately when its credential is edited");
    form.dispatchEvent(new h.window.SubmitEvent("submit",{cancelable:true}));
    assert(!oldList.textContent.includes("previous credential inventory"),"clear old protected data immediately at credential replacement");
    await settle();
    assert.equal(input.value,"fixture-legacy-b");assert(!detail.textContent.includes("fixture-legacy-a"));
    requireAdminElement("button","#clear-admin-token",h.document).click();await settle();
    assert.equal(input.value,"");
    assert(!requireAdminElement("div","#jobs-list",h.document).textContent.includes("legacy-job"));
    assert.equal(h.window.localStorage.length,0);assert.equal(h.window.sessionStorage.length,0);
    assert(!h.document.documentElement.outerHTML.includes("fixture-legacy-a"));
    assert(!h.document.documentElement.outerHTML.includes("fixture-legacy-b"));
    assert.deepEqual(h.errors,[]);
  }finally{await h.close();}
});
test("non-element delegated events leave account selection and settings unchanged",async()=>{
  const h=await fixture();
  try{
    await h.login();
    for(const selector of ["#account-settings-tabs","#admin-users-list","#personal-tokens-list"]){
      const text=h.document.createTextNode("fixture text target"),parent=h.document.querySelector(selector);assert(parent);parent.append(text);
      text.dispatchEvent(new h.window.Event("click",{bubbles:true}));
    }
    assert.deepEqual(h.errors,[]);
    assert.equal(requireAdminElement("form", "#edit-admin-user-form", h.document).hidden,true);
    assert.equal(requireAdminElement("button", "#settings-account-tab", h.document).getAttribute("aria-selected"),"true");
  }finally{await h.close();}
});
test("malformed inventory and Job collections show a read error instead of empty or successful data",async()=>{
  /** @type {readonly (readonly [string,unknown,string])[]} */
  const cases=[["/api/agents",{items:[]},"Agent"],["/api/agents",[{id:"invalid-agent",labels:[null]}],"Agent"],["/api/jobs",[null],"Job"]];
  for(const [path,body,label]of cases){
    const h=await fixture({responses:{[path]:body}});
    try{
      await h.login();
      assert.equal(requireAdminElement("section", "#status", h.document).textContent,`Invalid ${label} response.`);
      assert(requireAdminElement("section", "#status", h.document).classList.contains("error"));
      assert(!requireAdminElement("div", "#jobs-list", h.document).textContent.includes("invalid-agent"));
      assert.deepEqual(h.errors,[]);
    }finally{await h.close();}
  }
});
test("an optional observation panel can be absent without breaking personal account controls",async()=>{
  const h=await fixture({withoutObservation:true});
  try{
    await h.login();
    assert.equal(h.document.querySelector("#job-output"),null);
    assert(requireAdminElement("a", "#current-admin-user", h.document).textContent.includes("Fixture owner"));
    assert.deepEqual(h.errors,[]);
  }finally{await h.close();}
});
test("a late Agent detail cannot overwrite the newly selected Agent",async()=>{
  const pending=deferred(),delayed=pending.promise;
  const h=await fixture({responses:{
    "/api/agents":[{id:"agent-a",name:"Agent A",labels:[]},{id:"agent-b",name:"Agent B",labels:[]}],
    "/api/agents/agent-a/facts/latest":()=>delayed,
    "/api/agents/agent-b/facts/latest":{body:{hostname:"Agent B"}},
  }});
  try{
    await h.login();
    requireAdminElement("strong", '[data-agent-id="agent-b"] strong', h.document).click();await settle();
    assert(requireAdminElement("pre", "#facts-panel", h.document).textContent.includes("Agent B"));
    pending.resolve({body:{hostname:"Agent A"}});await settle();
    assert(requireAdminElement("pre", "#facts-panel", h.document).textContent.includes("Agent B"));
    assert(!requireAdminElement("pre", "#facts-panel", h.document).textContent.includes("Agent A"));
    assert.deepEqual(h.errors,[]);
  }finally{pending.resolve({body:{hostname:"Agent A"}});await h.close();}
});
test("one-time token display uses only a property, does not reappear on metadata reads and clears on dismissal",async()=>{
  const h=await fixture();
  try{
    await h.login();
    const form=requireAdminElement("form", "#personal-token-form", h.document),button=requireAdminElement("button", "button", form);
    const rect=new h.window.DOMRect(0,0,10,10);
    button.getClientRects=()=>({0:rect,length:1,item:index=>index===0?rect:null,[Symbol.iterator]:()=>[rect].values()});
    requireAdminElement("input", "#personal-token-label", h.document).value="Laptop";
    requireAdminElement("input", "#personal-token-password", h.document).value="fixture-private-password";
    form.dispatchEvent(new h.window.SubmitEvent("submit",{cancelable:true,submitter:button}));
    assert.equal(requireAdminElement("input", "#personal-token-password", h.document).value,"");
    await settle();
    const once=requireAdminElement("input", "#once-secret", h.document);
    assert.equal(once.value,"fixture-once-secret");assert.equal(once.type,"password");
    assert.equal(once.hasAttribute("value"),false);
    assert(!h.document.documentElement.outerHTML.includes("fixture-once-secret"));
    assert(!h.document.documentElement.outerHTML.includes("fixture-private-password"));
    assert.equal(h.calls.filter(c=>c.path==="/api/auth/tokens"&&c.options.method==="POST").length,1);
    requireAdminElement("button", "#dismiss-once-secret", h.document).click();await settle();
    assert.equal(once.value,"");assert.equal(requireAdminElement("section", "#once-secret-panel", h.document).hidden,true);
    assert.equal(h.document.activeElement,button,"closing returns keyboard focus to the originating action");
    requireAdminElement("button", "#refresh-personal-tokens", h.document).click();await settle();
    assert.equal(once.value,"");assert.equal(requireAdminElement("section", "#once-secret-panel", h.document).hidden,true);
    assert(requireAdminElement("div", "#personal-tokens-list", h.document).textContent.includes("Unlabeled token"));
  }finally{await h.close();}
});
test("viewer UI retains self credentials while owner controls and enrollment queries remain unavailable",async()=>{
  const h=await fixture({role:"viewer"});
  try{
    await h.login();
    assert.equal(requireAdminElement("article", "#personal-account-panel", h.document).hidden,false);
    assert.equal(requireAdminElement("article", "#owner-accounts-panel", h.document).hidden,true);
    assert.equal(h.calls.filter(c=>c.path.startsWith("/api/admin/users")||c.path.startsWith("/api/enrollment-tokens")).length,0);
    requireAdminElement("button", "#settings-controller-tab", h.document).click();await settle();
    assert.equal(requireAdminElement("article", ".token-panel", h.document).hidden,true,"do not show a false empty enrollment list to a forbidden role");
    const controls=[...h.document.querySelectorAll("#staged-trust-bundle-form input, #staged-trust-bundle-form button, #staged-trust-bundle-form textarea")];
    assert(controls.length>0,"the forbidden-role test must cover actual Controller controls");
    assert(controls.every(control=>{
      assert(control instanceof h.window.HTMLInputElement||control instanceof h.window.HTMLButtonElement||control instanceof h.window.HTMLTextAreaElement);
      return control.disabled;
    }));
  }finally{await h.close();}
});

test("owner create/edit/reset/disable binds current-password proofs and preserves immutable selected IDs",async()=>{
  const h=await fixture();
  try{
    await h.login();
    requireAdminElement("button", "#settings-people-tab", h.document).click();await settle();
    requireAdminElement("input", "#new-admin-username", h.document).value="second_person";
    requireAdminElement("input", "#new-admin-name", h.document).value="Second <person>";
    requireAdminElement("select", "#new-admin-role", h.document).value="operator";
    requireAdminElement("input", "#create-admin-password", h.document).value="fixture-private-password";
    requireAdminElement("form", "#create-admin-user-form", h.document).dispatchEvent(new h.window.SubmitEvent("submit",{cancelable:true}));
    assert.equal(requireAdminElement("input", "#create-admin-password", h.document).value,"");
    await settle();
    assert.equal(requireAdminElement("input", "#once-secret", h.document).value,"fixture-once-setup");
    requireAdminElement("button", "#dismiss-once-secret", h.document).click();
    const row=requireAdminElement("button", '[data-user-id="usr_fixture_B"]', h.document);assert(row);
    assert(row.innerHTML.includes("&lt;person&gt;"));row.click();
    assert.equal(h.document.activeElement,requireAdminElement("input", "#edit-admin-name", h.document));
    requireAdminElement("select", "#edit-admin-role", h.document).value="viewer";
    requireAdminElement("input", "#edit-admin-password", h.document).value="fixture-private-password";
    requireAdminElement("form", "#edit-admin-user-form", h.document).dispatchEvent(new h.window.SubmitEvent("submit",{cancelable:true}));
    await settle();
    const patch=h.calls.find(c=>c.path==="/api/admin/users/usr_fixture_B"&&c.options.method==="PATCH");
    assert(patch&&patch.options.headers);
    assert.equal(record(requestBody(patch.options)).role,"viewer");
    assert.equal(patch.options.headers["X-Fleet-CSRF"],"fixture-private-csrf");
    requireAdminElement("input", "#edit-admin-password", h.document).value="fixture-private-password";
    requireAdminElement("button", "#reset-admin-password", h.document).click();await settle();
    assert.equal(requireAdminElement("input", "#once-secret", h.document).value,"fixture-once-reset","reset-only wire response must display the new code once");
    requireAdminElement("button", "#dismiss-once-secret", h.document).click();
    requireAdminElement("input", "#edit-admin-password", h.document).value="fixture-private-password";
    requireAdminElement("button", "#disable-admin-user", h.document).click();await settle();
    const disabled=h.calls.find(c=>c.options.method==="PATCH"&&record(requestBody(c.options)).disable===true);assert(disabled);
    assert.equal(disabled.path,"/api/admin/users/usr_fixture_B");
    assert(requireAdminElement("div", "#admin-users-list", h.document).textContent.includes("disabled"));
    assert(!h.document.documentElement.outerHTML.includes("fixture-private-password"));
  }finally{await h.close();}
});
test("an authentication error is announced and associated with the submitted fields without retaining proof",async()=>{
  const h=await fixture({loginStatus:401});
  try{
    await h.login();
    assert.equal(requireAdminElement("section", "#account-error", h.document).hidden,false);
    assert.equal(requireAdminElement("section", "#account-error", h.document).getAttribute("role"),"alert");
    assert.equal(requireAdminElement("form", "#personal-login-form", h.document).getAttribute("aria-describedby"),"account-error");
    assert.equal(requireAdminElement("input", "#login-password", h.document).getAttribute("aria-invalid"),"true");
    assert.equal(requireAdminElement("input", "#login-password", h.document).value,"");
    assert(!h.document.documentElement.outerHTML.includes("fixture-private-password"));
  }finally{await h.close();}
});

test("Settings divides personal, people and Controller flows with keyboard-operable tabs",async()=>{
  const h=await fixture();
  try{
    await h.login();
    const account=requireAdminElement("button", "#settings-account-tab", h.document);
    const people=requireAdminElement("button", "#settings-people-tab", h.document);
    const controller=requireAdminElement("button", "#settings-controller-tab", h.document);
    assert(account&&people&&controller,"separate related Settings flows rather than stacking every form");
    assert.equal(account.getAttribute("aria-selected"),"true");
    assert.equal(requireAdminElement("article", "#personal-account-panel", h.document).hidden,false);
    assert.equal(requireAdminElement("article", "#owner-accounts-panel", h.document).hidden,true);
    account.focus();account.dispatchEvent(new h.window.KeyboardEvent("keydown",{key:"ArrowRight",bubbles:true,cancelable:true}));
    assert.equal(h.document.activeElement,people);
    assert.equal(people.getAttribute("aria-selected"),"true");
    assert.equal(requireAdminElement("article", "#owner-accounts-panel", h.document).hidden,false);
    assert.equal(requireAdminElement("section", "#controller-settings-panel", h.document).hidden,true);
    people.dispatchEvent(new h.window.KeyboardEvent("keydown",{key:"End",bubbles:true,cancelable:true}));
    assert.equal(h.document.activeElement,controller);
    assert.equal(requireAdminElement("section", "#controller-settings-panel", h.document).hidden,false);
  }finally{await h.close();}
});

test("non-owner roles keep server-derived Controller and Job capabilities distinct",async()=>{
  for(const role of /** @type {const} */ (["admin","operator","viewer"])){
    const h=await fixture({role});
    try{
      await h.login();
      assert.equal(requireAdminElement("button", "#settings-people-tab", h.document).hidden,true);
      requireAdminElement("button", "#settings-controller-tab", h.document).click();await settle();
      assert.equal(requireAdminElement("article", ".token-panel", h.document).hidden,role!=="admin");
      const staged=requireAdminElement("button", "#staged-trust-bundle-form button", h.document);
      assert.equal(staged.disabled,role!=="admin");
      h.window.location.hash="#run";
      h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));await settle();
      assert.equal(requireAdminElement("button", "#run-command-form button[type=submit]", h.document).disabled,role==="viewer");
      assert.equal(requireAdminElement("select", "#command-agent", h.document).disabled,role==="viewer");
      assert.equal(requireAdminElement("select", "#command-target-mode", h.document).disabled,role==="viewer");
      assert.equal(requireAdminElement("select", "#command-args-mode", h.document).disabled,role==="viewer");
      assert.equal(requireAdminElement("button", "#add-command-argument", h.document).disabled,role==="viewer");
      assert.equal(requireAdminElement("p", "#job-permission-note", h.document).hidden,role!=="viewer");
    }finally{await h.close();}
  }
});

test("empty display text falls back to username and a maximum Unicode display name remains plain text",async()=>{
  for(const displayName of ["","💼".repeat(120)]){
    const h=await fixture({restored:true,displayName});
    try{
      const header=requireAdminElement("a", "#current-admin-user", h.document);
      assert.equal(header.textContent,(displayName||"fixture_owner")+" · owner");
      assert.equal(header.children.length,0);
      assert.equal(header.getAttribute("href"),"#settings");
      assert(requireAdminElement("input", "#new-admin-name", h.document).maxLength>=displayName.length,"a valid 120-code-point name must fit the HTML UTF-16 input limit");
      assert(requireAdminElement("input", "#edit-admin-name", h.document).maxLength>=displayName.length);
    }finally{await h.close();}
  }
});

/** @param {'controller'|'agent'} scope @param {'normal'|'blocked'} [state] */
function storageFixture(scope,state="normal") {
  const value=record(JSON.parse(readFileSync(new URL("../../crates/fleet-protocol/tests/fixtures/storage-agent-v1.json",import.meta.url),"utf8")));
  value.scope=scope;value.state=state;value.reason=state==="blocked"?"low_space":null;
  assert(Array.isArray(value.volumes));const volume=record(value.volumes[0]);volume.state=state;volume.reason=value.reason;volume.available_bytes=state==="blocked"?"10":"900";
  assert(Array.isArray(value.components));record(value.components[0]).logical_bytes="18446744073709551615";
  if(scope==="controller") {
    value.logical_journal=null;
    assert(Array.isArray(value.locations));record(value.locations[0]).id="controller_database";record(value.locations[1]).id="controller_artifacts";
    const original=record(value.components[0]);value.components=["controller_database","controller_wal","controller_shm","artifacts"].map(id=>({...original,id}));
  }
  return value;
}

test("real Overview and Agent hosts show readonly precise storage to every existing read role and clear on logout",async()=>{
  for(const role of /** @type {const} */(["owner","admin","operator","viewer"])) {
    const h=await fixture({role,restored:true,responses:{
      "/api/storage":storageFixture("controller","blocked"),
      "/api/agents":[{id:"agent-1",name:"Fixture agent",connected:true}],
      "/api/agents/agent-1/metrics/latest":{agent_id:"agent-1",collected_at_ms:100000,body:{fleet_storage:storageFixture("agent")}},
    }});
    try {
      assert(!h.calls.some(call=>call.path==="/api/storage"),"inactive Overview must not poll");
      h.window.location.hash="#overview";h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));await settle();
      const controller=requireAdminElement("div","#controller-storage",h.document);
      assert.equal(controller.querySelector(".storage-state")?.textContent,"Blocked");
      assert(controller.textContent?.includes("18,446,744,073,709,551,615 B"));
      assert.equal(controller.querySelectorAll("input,select,button,form").length,0);
      h.window.location.hash="#agents";h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));await settle();
      const agent=requireAdminElement("div","#agent-storage",h.document);assert(!agent.hidden);
      assert.equal(agent.querySelector(".storage-state")?.textContent,"Normal");assert(agent.textContent?.includes("Logical report journal"));
      assert(!agent.textContent?.includes("offline"));
      requireAdminElement("button","#logout-admin",h.document).click();await settle();
      assert(!controller.textContent?.includes("18,446,744,073,709,551,615"));assert(!agent.textContent?.includes("18,446,744,073,709,551,615"));
    }finally{await h.close();}
  }
});

test("actual Agent selection discards an old diagnostic response after another Agent is visible",async()=>{
  const old=deferred();
  const h=await fixture({restored:true,responses:{
    "/api/agents":[{id:"agent-1",name:"One",connected:true},{id:"agent-2",name:"Two",connected:true}],
    "/api/agents/agent-1/metrics/latest":()=>old.promise,
    "/api/agents/agent-2/metrics/latest":{agent_id:"agent-2",collected_at_ms:100000,body:{fleet_storage:storageFixture("agent","blocked")}},
  }});
  try {
    h.window.location.hash="#agents";h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));await settle();
    requireAdminElement("button",'[data-agent-id="agent-2"]',h.document).click();await settle();
    const panel=requireAdminElement("div","#agent-storage",h.document);
    assert.equal(panel.querySelector(".storage-state")?.textContent,"Blocked");
    assert(h.calls.some(call=>call.path==="/api/agents/agent-1/metrics/latest"&&call.options.signal?.aborted));
    old.resolve({agent_id:"agent-1",collected_at_ms:100000,body:{fleet_storage:storageFixture("agent")}});await settle();
    assert.equal(panel.querySelector(".storage-state")?.textContent,"Blocked");
  }finally{old.resolve(null);await settle();await h.close();}
});

test("Run opens a selected Job's audit and reads older matches without mixing jobs or sessions", async () => {
  const job = { id: "command-42", status: "success", target_agents: [] };
  const other = { ...job, id: "command-421" };
  const pending = deferred();
  const pendingLogout = deferred();
  let waitForOldPage = false;
  const request = { category: "job", action: "job_created", actor: "requester-A", target: job.id };
  const approval = { category: "approval", action: "approval_approved", actor: "approver-B", target: job.id };
  const completion = { category: "job", action: "job_completed", actor: "controller", target: job.id };
  const unrelated = { ...request, target: other.id, actor: "other-requester" };
  /** @type {()=>unknown} */
  let freshAuditRead = () => ({ items: [unrelated], next_cursor: "older" });
  const h = await fixture({
    restored: true,
    responses: {
      "/api/jobs": [job, other],
      ["/api/jobs/" + job.id]: job,
      ["/api/jobs/" + other.id]: other,
      ["/api/jobs/" + job.id + "/output-page"]: { items: [], next_after: "op1.job", has_more: false, caught_up: true, history: "tracked", job_status: "success" },
      ["/api/jobs/" + other.id + "/output-page"]: { items: [], next_after: "op1.other", has_more: false, caught_up: true, history: "tracked", job_status: "success" },
    },
    audit: url => url.searchParams.get("before")
      ? waitForOldPage ? pending.promise : { items: [completion, approval, request], next_cursor: null }
      : freshAuditRead(),
  });
  try {
    const go = async (/** @type {string} */ route) => {
      h.window.location.hash = route;
      h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
      await settle();
    };
    const button = (/** @type {string} */ selector) => requireAdminElement("button", selector, h.document);
    const auditList = requireAdminElement("div", "#audit-list", h.document);
    await go("#run");
    button('[data-job-id="command-42"]').click();
    await settle();
    assert.equal(h.document.activeElement?.id, "selected-job");
    const open = button("#view-job-audit");
    assert.equal(open.hidden, false);
    open.click();
    await go("#audit");
    assert.equal(h.window.location.hash, "#audit");
    assert.equal(h.document.activeElement?.getAttribute("data-route-focus"), "audit");
    assert.match(h.document.querySelector("#audit-job-scope")?.textContent || "", /command-42$/);
    assert.doesNotMatch(auditList.textContent, /other-requester|No audit events/);
    assert.match(h.document.querySelector("#audit-page-status")?.textContent || "", /Load more/);
    button("#load-more-audit").click();
    await settle();
    assert.match(auditList.textContent, /Requester: requester-A/);
    assert.match(auditList.textContent, /Approver: approver-B/);
    assert.deepEqual(Array.from(auditList.querySelectorAll("strong"), element => element.textContent),
      ["job_created", "approval_approved", "job_completed"]);
    assert.doesNotMatch(auditList.textContent, /other-requester/);
    assert.equal(button("#load-more-audit").disabled, true);

    button("#refresh-audit").click();
    await settle();
    waitForOldPage = true;
    button("#load-more-audit").click();
    await go("#run");
    button('[data-job-id="command-421"]').click();
    await settle();
    open.click();
    await go("#audit");
    pending.resolve({ items: [request, approval], next_cursor: null });
    await settle();
    assert.match(auditList.textContent, /other-requester/);
    assert.doesNotMatch(auditList.textContent, /requester-A|approver-B/);

    requireAdminElement("a", '[data-route-link="audit"]', h.document).click();
    await settle();
    assert.match(auditList.textContent, /other-requester/);
    assert.equal(h.document.querySelector("#audit-job-scope")?.hasAttribute("hidden"), true);

    await go("#run");
    button('[data-job-id="command-42"]').click();
    await settle();
    freshAuditRead = () => ({ items: [unrelated], next_cursor: null });
    open.click();
    await go("#audit");
    assert.match(auditList.textContent, /No audit events/);
    freshAuditRead = () => ({ invalid: true });
    button("#refresh-audit").click();
    await settle();
    assert.match(h.document.querySelector("#audit-page-status")?.textContent || "", /could not be loaded/);
    freshAuditRead = () => pendingLogout.promise;
    button("#refresh-audit").click();
    button("#logout-admin").click();
    pendingLogout.resolve({ items: [request, approval], next_cursor: null });
    await settle();
    assert.doesNotMatch(auditList.textContent, /other-requester|requester-A|approver-B/);
    assert.equal(h.document.querySelector("#audit-job-scope")?.hasAttribute("hidden"), true);
  } finally {
    await h.close();
  }
});

test("Audit opens the exact Job result for creation and approval rows and clears output on a missing Job", async () => {
  const first = { id: "audit-job-42", status: "success", target_agents: [{ agent_id: "agent-a", assignment_status: "succeeded" }] };
  const second = { id: "audit-job-421", status: "success", target_agents: [{ agent_id: "agent-b", assignment_status: "succeeded" }] };
  const missing = { id: "audit-job-missing" };
  const created = { category: "job", action: "job_created", actor: "requester", target: first.id };
  const approved = { category: "approval", action: "approval_approved", actor: "approver", target: second.id };
  const items = [created, approved, { ...created, target: missing.id },
    { ...approved, category: "security" }, { ...created, action: "job_completed" }, { ...created, target: "" }];
  /** @param {string} agent @param {string} data */
  const storedOutput = (agent, data) => {
    let firstPage = true;
    return () => {
      const fragments = firstPage ? [{ chunk_key: "1", agent_id: agent, stream: "stdout", sequence: "0", offset_bytes: "0",
        total_bytes: String(data.length), data, chunk_complete: true }] : [];
      firstPage = false;
      return { items: fragments, next_after: "op1.end", has_more: false, caught_up: true, history: "tracked", job_status: "success" };
    };
  };
  const h = await fixture({ restored: true, audit: () => ({ items, next_cursor: null }), responses: {
    "/api/jobs": [first],
    ["/api/jobs/" + first.id]: first,
    ["/api/jobs/" + second.id]: second,
    ["/api/jobs/" + first.id + "/output-page"]: storedOutput("agent-a", "first output"),
    ["/api/jobs/" + second.id + "/output-page"]: storedOutput("agent-b", "second output"),
  } });
  try {
    const list = requireAdminElement("div", "#audit-list", h.document);
    const result = requireAdminElement("article", "#selected-job", h.document);
    const output = requireAdminElement("pre", "#job-output", result);
    const status = requireAdminElement("p", "#job-observation-status", result);
    const goToAudit = async () => {
      h.window.location.hash = "#audit";
      h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
      await settle();
    };
    /** @param {string} id */
    const open = async (id) => {
      const before = h.calls.length;
      requireAdminElement("button", `[data-audit-job-id="${id}"]`, list).click();
      assert.equal(h.window.location.hash, "#run");
      h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
      await settle();
      assert.equal(h.document.activeElement, result);
      assert.deepEqual(h.calls.slice(before).filter(c => /^\/api\/jobs\/[^/]+$/.test(c.path)).map(c => c.path), ["/api/jobs/" + id]);
    };
    await goToAudit();
    assert.deepEqual(Array.from(list.querySelectorAll("[data-audit-job-id]"), element => element.getAttribute("data-audit-job-id")),
      [first.id, second.id, missing.id]);
    await open(first.id);
    assert.match(output.textContent, /first output/);
    await goToAudit();
    await open(second.id);
    assert.match(status.textContent, /audit-job-421/);
    assert.match(output.textContent, /agent-b · stdout\]\nsecond output/);
    assert.doesNotMatch(output.textContent, /first output/);
    await goToAudit();
    await open(missing.id);
    assert.match(status.textContent, /audit-job-missing.*not found/i);
    assert.doesNotMatch(output.textContent, /first output|second output/);
    assert(h.calls.every(call => !call.options.method || call.options.method === "GET"));
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Prepare command carries the displayed Agent into Run and resets target-specific confirmation", async () => {
  const first = { id: "agent-web-a", name: "Web" };
  const second = { id: "agent-web-b", name: "Web" };
  let agents = [first, second];
  const h = await fixture({ restored: true, responses: {
    "/api/agents": () => agents,
    "/api/selectors/preview": { matched_count: 1, selected_count: 1,
      agents: [{ agent_id: first.id, selected_for_dispatch: true }] },
  } });
  try {
    /** @param {string} route */
    const go = async (route) => {
      h.window.location.hash = route;
      h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
      await settle();
    };
    await go("#run");
    const mode = requireAdminElement("select", "#command-target-mode", h.document);
    const picker = requireAdminElement("select", "#command-agent", h.document);
    const program = requireAdminElement("input", "#command-program", h.document);
    const argumentsInput = requireAdminElement("input", "#command-args", h.document);
    const confirm = requireAdminElement("input", '#run-command-form [name="confirm-risk"]', h.document);
    const selector = requireAdminElement("input", "#command-selector", h.document);
    const preview = requireAdminElement("div", "#command-target-preview", h.document);
    assert.equal(picker.value, "");
    program.value = "printf";
    argumentsInput.value = "before navigation";
    mode.value = "selector";
    mode.dispatchEvent(new h.window.Event("change", { bubbles: true }));
    selector.value = "role=web";
    confirm.checked = true;
    requireAdminElement("button", "#preview-command-targets", h.document).click();
    await settle();
    assert.match(preview.textContent, /agent-web-a/);
    await go("#agents");
    const row = requireAdminElement("button", '[data-agent-id="agent-web-b"]', h.document);
    row.focus();
    row.click();
    assert.equal(h.document.activeElement, row);
    const detail = requireAdminElement("div", "#agent-detail", h.document);
    const prepare = requireAdminElement("button", "[data-prepare-command-agent]", detail);
    assert.match(detail.textContent, /Web.*agent-web-b/s);
    assert.equal(prepare.dataset.prepareCommandAgent, second.id);
    const before = h.calls.length;
    prepare.click();
    await go("#run");
    assert.equal(h.document.activeElement, program);
    assert.equal(mode.value, "agent");
    assert.equal(picker.value, second.id);
    assert.equal(program.value, "printf");
    assert.equal(argumentsInput.value, "before navigation");
    assert.equal(confirm.checked, false);
    assert.equal(selector.value, "");
    assert.equal(preview.hidden, true);
    assert.doesNotMatch(preview.textContent, /agent-web-a/);
    assert(h.calls.slice(before).every(call => !call.options.method || call.options.method === "GET"));

    const refresh = requireAdminElement("button", "#refresh-controller", h.document);
    agents = [second, first];
    refresh.click();
    await settle();
    assert.equal(picker.value, second.id);
    agents = [first];
    refresh.click();
    await settle();
    assert.equal(picker.value, "");
    assert.match(requireAdminElement("p", "#command-agent-summary", h.document).textContent, /no longer listed/i);
    await go("#agents");
    requireAdminElement("button", "[data-prepare-command-agent]", detail).click();
    await go("#run");
    assert.equal(picker.value, first.id);
    requireAdminElement("button", "#logout-admin", h.document).click();
    await settle();
    assert.equal(picker.value, "");
    assert.equal(detail.querySelector("[data-prepare-command-agent]"), null);
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Prepare command is unavailable to a viewer who can inspect the Agent", async () => {
  const h = await fixture({ role: "viewer", restored: true, responses: {
    "/api/agents": [{ id: "agent-view", name: "Viewable Agent" }],
  } });
  try {
    h.window.location.hash = "#agents";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const detail = requireAdminElement("div", "#agent-detail", h.document);
    assert.match(detail.textContent, /Viewable Agent.*agent-view/s);
    assert.equal(detail.querySelector("[data-prepare-command-agent]"), null);
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Run submits the explicitly selected Agent and keeps selector preview scoped to its mode", async () => {
  const agentA = { id: "agent-web-a", name: "Web" };
  const agentB = { id: "agent-web-b", name: "Web" };
  let agents = [agentA, agentB];
  const preview = deferred();
  let delayed = true;
  const selectorResult = { matched_count: 1, selected_count: 1, agents: [{ agent_id: agentA.id, selected_for_dispatch: true }] };
  const h = await fixture({ responses: {
    "/api/agents": () => agents,
    "/api/selectors/preview": () => delayed ? preview.promise : selectorResult,
    "/api/jobs/command": (/** @type {import('../types/api.js').ClientRequestInit} */ options) => ({
      job_id: record(requestBody(options)).job_id, status: "queued", target_count: 1,
    }),
  }});
  try {
    await h.login();
    h.window.location.hash = "#run";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const mode = requireAdminElement("select", "#command-target-mode", h.document);
    const picker = requireAdminElement("select", "#command-agent", h.document);
    const summary = requireAdminElement("p", "#command-agent-summary", h.document);
    const form = requireAdminElement("form", "#run-command-form", h.document);
    const selector = requireAdminElement("input", "#command-selector", h.document);
    const previewButton = requireAdminElement("button", "#preview-command-targets", h.document);
    const confirm = requireAdminElement("input", '[name="confirm-risk"]', form);
    const submissions = () => h.calls.filter(call => call.path === "/api/jobs/command").map(call => record(requestBody(call.options)));
    const change = (/** @type {HTMLSelectElement} */ control, /** @type {string} */ value) => {
      control.value = value;
      control.dispatchEvent(new h.window.Event("change", { bubbles: true }));
    };
    const submit = async () => {
      confirm.checked = true;
      form.dispatchEvent(new h.window.SubmitEvent("submit", { cancelable: true }));
      await settle();
    };
    const refresh = async () => {
      requireAdminElement("button", "#refresh-controller", h.document).click();
      await settle();
    };

    assert.equal(picker.value, "");
    await submit();
    assert.equal(submissions().length, 0);
    change(picker, agentB.id);
    assert.match(summary.textContent, /Web.*agent-web-b/);
    agents = [agentB, agentA];
    await refresh();
    assert.equal(picker.value, agentB.id);
    await submit();
    assert.equal(submissions().length, 1);
    assert.deepEqual(submissions()[0].target_agent_ids, [agentB.id]);
    assert.equal(submissions()[0].selector, undefined);

    agents = [agentA];
    await refresh();
    assert.equal(picker.value, "");
    assert.match(summary.textContent, /no longer listed/i);
    await submit();
    assert.equal(submissions().length, 1);

    change(mode, "selector");
    selector.value = "role=web";
    previewButton.click();
    await settle();
    await submit();
    change(mode, "agent");
    preview.resolve(selectorResult);
    await settle();
    assert.equal(picker.value, "");
    assert.doesNotMatch(requireAdminElement("div", "#command-target-preview", h.document).textContent, /agent-web-a/);
    assert.equal(selector.value, "");
    assert.equal(submissions().length, 1);
    change(mode, "selector");
    delayed = false;
    selector.value = "role=web";
    await submit();
    assert.equal(submissions().length, 2);
    assert.deepEqual(submissions()[1].target_agent_ids, []);
    assert.equal(submissions()[1].selector, "role=web");

    change(mode, "agent");
    change(picker, agentA.id);
    requireAdminElement("button", "#logout-admin", h.document).click();
    await settle();
    assert.equal(picker.value, "");
    assert.equal(picker.options.length, 1);
    assert.doesNotMatch(summary.textContent, /agent-web-a/);
  } finally {
    await h.close();
  }
});

test("Run submits only the visible argument format and keeps each separate value exact", async () => {
  const agentId = "agent-command-args";
  const h = await fixture({ responses: {
    "/api/agents": [{ id: agentId, name: "Test Agent" }],
    "/api/jobs/command": (/** @type {import('../types/api.js').ClientRequestInit} */ options) => ({
      job_id: record(requestBody(options)).job_id, status: "queued", target_count: 1,
    }),
  }});
  try {
    await h.login();
    h.window.location.hash = "#run";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const form = requireAdminElement("form", "#run-command-form", h.document);
    const mode = requireAdminElement("select", "#command-args-mode", form);
    const simple = requireAdminElement("input", "#command-args", form);
    const add = requireAdminElement("button", "#add-command-argument", form);
    const picker = requireAdminElement("select", "#command-agent", form);
    const risk = requireAdminElement("input", '[name="confirm-risk"]', form);
    const submissions = () => h.calls.filter(call => call.path === "/api/jobs/command").map(call => record(requestBody(call.options)));
    const fields = () => Array.from(form.querySelectorAll('textarea[name="argument"]'));
    const changeMode = (/** @type {string} */ value) => {
      mode.value = value;
      mode.dispatchEvent(new h.window.Event("change", { bubbles: true }));
    };
    const submit = async () => {
      form.dispatchEvent(new h.window.SubmitEvent("submit", { cancelable: true }));
      await settle();
    };

    assert.equal(mode.value, "words");
    simple.value = "  -a  -b ";
    picker.value = agentId;
    changeMode("separate");
    assert.equal(fields().length, 0);
    add.click();
    const first = requireAdminElement("textarea", '[name="argument"]', form);
    assert.equal(h.document.activeElement, first);
    first.value = '  Fleet "ready"  ';
    add.click();
    const second = fields()[1];
    assert.equal(h.document.activeElement, second);
    add.click();
    requireAdminElement("button", '[aria-label="Remove argument 3"]', form).click();
    assert.equal(h.document.activeElement, second);
    assert.equal(fields().length, 2);
    await submit();
    assert.equal(submissions().length, 0);

    risk.checked = true;
    await submit();
    assert.deepEqual(submissions()[0].args, ['  Fleet "ready"  ', ""]);
    assert.deepEqual(submissions()[0].target_agent_ids, [agentId]);
    changeMode("words");
    await submit();
    assert.deepEqual(submissions()[1].args, ["-a", "-b"]);

    changeMode("separate");
    requireAdminElement("button", '[aria-label="Remove argument 1"]', form).click();
    assert.equal(h.document.activeElement, second);
    assert.equal(fields()[0], second);
    requireAdminElement("button", '[aria-label="Remove argument 1"]', form).click();
    assert.equal(h.document.activeElement, add);
    await submit();
    assert.deepEqual(submissions()[2].args, []);

    add.click();
    requireAdminElement("textarea", '[name="argument"]', form).value = "previous draft";
    requireAdminElement("button", "#logout-admin", h.document).click();
    await settle();
    assert.equal(mode.value, "words");
    assert.equal(simple.value, "");
    assert.equal(fields().length, 0);
  } finally {
    await h.close();
  }
});

test("Agents searches the loaded names and IDs without changing the selected Agent or Run draft", async () => {
  const first = { id: "agent-alpha-07", name: "Web East" };
  const second = { id: "agent-beta-13", name: "Web East Replica" };
  let agents = [first, second];
  const h = await fixture({ responses: { "/api/agents": () => agents } });
  try {
    await h.login();
    h.window.location.hash = "#agents";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const input = requireAdminElement("input", "#agent-filter", h.document);
    const status = requireAdminElement("p", "#agent-filter-status", h.document);
    const list = requireAdminElement("div", "#agents-list", h.document);
    const detail = requireAdminElement("div", "#agent-detail", h.document);
    const picker = requireAdminElement("select", "#command-agent", h.document);
    const refresh = requireAdminElement("button", "#refresh-controller", h.document);
    const rowIds = () => Array.from(list.querySelectorAll("[data-agent-id]"), row => row.getAttribute("data-agent-id"));
    /** @param {string} value */
    const search = (value) => {
      input.value = value;
      input.dispatchEvent(new h.window.Event("input", { bubbles: true }));
    };

    picker.value = first.id;
    picker.dispatchEvent(new h.window.Event("change", { bubbles: true }));
    assert.match(detail.textContent, /Web East.*agent-alpha-07/s);
    const before = h.calls.length;
    input.focus();
    search("WEB EAST");
    assert.deepEqual(rowIds(), [first.id, second.id]);
    search("BETA-13");
    assert.deepEqual(rowIds(), [second.id]);
    assert.match(list.textContent, /Web East Replica.*agent-beta-13/s);
    assert.match(detail.textContent, /agent-alpha-07/);
    assert.equal(picker.value, first.id);
    assert.equal(h.document.activeElement, input);
    assert.match(status.textContent, /1 of 2 Agents/);
    search("missing");
    assert.deepEqual(rowIds(), []);
    assert.match(status.textContent, /No Agents match/);
    search("");
    assert.deepEqual(rowIds(), [first.id, second.id]);
    assert.equal(h.calls.length, before, "editing the search sends no API requests");

    search("BETA-13");
    agents = [second, first];
    refresh.click();
    await settle();
    assert.equal(input.value, "BETA-13");
    assert.deepEqual(rowIds(), [second.id]);
    assert.match(detail.textContent, /agent-alpha-07/);
    requireAdminElement("button", '[data-agent-id="agent-beta-13"]', list).click();
    assert.match(detail.textContent, /Web East Replica.*agent-beta-13/s);
    assert.equal(picker.value, first.id);
    search("");
    assert.deepEqual(rowIds(), [second.id, first.id]);

    agents = [];
    search("absent");
    refresh.click();
    await settle();
    assert.match(list.textContent, /No agents enrolled/);
    assert.equal(status.textContent, "");
    requireAdminElement("button", "#logout-admin", h.document).click();
    await settle();
    assert.equal(input.value, "");
    assert.equal(status.textContent, "");
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Agent key revocation confirms the exact selected ID across search, cancellation and repeated clicks", async () => {
  const agentA = { id: "agent-alpha", name: "Same server", connected: true };
  const agentB = { id: "agent-beta", name: "Same server", connected: true };
  const revoke = deferred();
  const pathB = "/api/agents/agent-beta/revoke-key";
  const h = await fixture({ responses: {
    "/api/agents": [agentA, agentB],
    [pathB]: () => revoke.promise,
  } });
  try {
    await h.login();
    h.window.location.hash = "#agents";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const detail = requireAdminElement("div", "#agent-detail", h.document);
    const trigger = () => requireAdminElement("button", "[data-revoke-agent]", detail);
    const input = requireAdminElement("input", "#agent-filter", h.document);
    input.value = "beta";
    input.dispatchEvent(new h.window.Event("input", { bubbles: true }));
    const dialog = requireAdminElement("dialog", "#agent-revoke-dialog", h.document);
    // jsdom models the open attribute, while Chrome covers native focus and Escape.
    dialog.showModal = () => { dialog.open = true; };
    dialog.close = () => { dialog.open = false; };
    const requests = () => h.calls.filter(call => call.path.endsWith("/revoke-key"));
    const confirm = requireAdminElement("button", "#confirm-agent-revoke", dialog);
    const cancel = requireAdminElement("button", "#cancel-agent-revoke", dialog);
    assert.equal(trigger().dataset.revokeAgent, agentA.id);
    trigger().click();
    assert(dialog.open);
    assert.match(dialog.textContent, /Same server.*agent-alpha/s);
    assert.doesNotMatch(dialog.textContent, /agent-beta/);
    cancel.click();
    assert(!dialog.open);
    assert.equal(requests().length, 0);

    requireAdminElement("button", '[data-agent-id="agent-beta"]', h.document).click();
    const picker = requireAdminElement("select", "#command-agent", h.document);
    const risk = requireAdminElement("input", '#run-command-form [name="confirm-risk"]', h.document);
    const args = requireAdminElement("input", "#command-args", h.document);
    picker.value = agentB.id;
    risk.checked = true;
    args.value = "keep this draft";
    trigger().click();
    assert.match(dialog.textContent, /Same server.*agent-beta/s);
    assert.match(dialog.textContent, /disconnect/i);
    confirm.click();
    confirm.click();
    trigger().click();
    assert(!dialog.open);
    assert.deepEqual(requests().map(call => [call.path, call.options.method]), [[pathB, "POST"]]);
    revoke.resolve({ ...agentB, revoked: true, connected: false, status: "offline" });
    await settle();
    assert(trigger().disabled);
    assert.match(detail.textContent, /offline.*disconnected/s);
    const prepare = requireAdminElement("button", "[data-prepare-command-agent]", detail);
    assert(prepare.disabled);
    assert.match(detail.querySelector(".agent-detail-identity")?.textContent ?? "", /agent-beta.*Key revoked/s);
    prepare.disabled = false;
    prepare.click();
    assert.equal(h.window.location.hash, "#agents");
    assert.equal(picker.value, "");
    assert.equal(risk.checked, false);
    assert.equal(args.value, "keep this draft");
    assert.match(requireAdminElement("p", "#command-agent-summary", h.document).textContent, /agent-beta.*key was revoked/s);
    assert.equal(h.calls.filter(call => call.path === "/api/jobs/command").length, 0);
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Agent key revocation is unavailable to an operator who can prepare a command", async () => {
  const h = await fixture({ role: "operator", restored: true, responses: {
    "/api/agents": [{ id: "agent-visible", name: "Visible server" }],
  } });
  try {
    h.window.location.hash = "#agents";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const detail = requireAdminElement("div", "#agent-detail", h.document);
    assert(detail.querySelector("[data-prepare-command-agent]"));
    assert.equal(detail.querySelector("[data-revoke-agent]"), null);
    requireAdminElement("button", "#confirm-agent-revoke", h.document).click();
    assert.equal(h.calls.filter(call => call.path.endsWith("/revoke-key")).length, 0);
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Run retires a revoked draft target after refresh and guards revoked selections on submit", async () => {
  const online = { id: "agent-alpha", name: "Web", connected: true };
  const target = { id: "agent-beta", name: "Web", connected: true };
  const offline = { id: "agent-offline", name: "Web spare", connected: false, status: "offline" };
  /** @type {import('../types/admin-view.js').AgentView[]} */
  let agents = [online, target, offline];
  const h = await fixture({ responses: { "/api/agents": () => agents } });
  try {
    await h.login();
    h.window.location.hash = "#run";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const form = requireAdminElement("form", "#run-command-form", h.document);
    const picker = requireAdminElement("select", "#command-agent", form);
    const program = requireAdminElement("input", "#command-program", form);
    const args = requireAdminElement("input", "#command-args", form);
    const summary = requireAdminElement("p", "#command-agent-summary", form);
    const risk = requireAdminElement("input", '[name="confirm-risk"]', form);
    const refresh = requireAdminElement("button", "#refresh-controller", h.document);
    const submit = async () => {
      form.dispatchEvent(new h.window.SubmitEvent("submit", { cancelable: true }));
      await settle();
    };

    picker.value = target.id;
    program.value = "printf";
    args.value = "preserved draft";
    risk.checked = true;
    agents = [online, { ...target, connected: false, status: "offline", revoked: true }, offline];
    refresh.click();
    await settle();
    assert.equal(picker.value, "");
    assert.equal(risk.checked, false);
    assert.match(summary.textContent, /agent-beta.*key was revoked.*Choose another Agent/i);
    assert.equal(program.value, "printf");
    assert.equal(args.value, "preserved draft");
    assert(picker.options[2].disabled);
    assert.match(picker.options[2].textContent, /agent-beta.*key revoked/i);
    assert(!picker.options[3].disabled);
    await submit();
    assert.equal(h.document.activeElement, picker);
    assert.match(summary.textContent, /agent-beta/);

    picker.value = target.id;
    risk.checked = true;
    await submit();
    assert.equal(picker.value, "");
    assert.equal(risk.checked, false);
    assert.equal(h.calls.filter(call => call.path === "/api/jobs/command").length, 0);
    picker.value = online.id;
    picker.dispatchEvent(new h.window.Event("change", { bubbles: true }));
    assert.match(summary.textContent, /agent-alpha/);
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});

test("Run requires confirmation again when the selected Agent changes", async () => {
  const agentA = { id: "agent-web-a", name: "Web" };
  const agentB = { id: "agent-web-b", name: "Web" };
  let agents = [agentA, agentB];
  const h = await fixture({ restored: true, responses: {
    "/api/agents": () => agents,
    "/api/jobs/command": (/** @type {import('../types/api.js').ClientRequestInit} */ options) => ({
      job_id: record(requestBody(options)).job_id,
      status: "pending_approval", approval_request_id: "approval-b", target_count: 1,
    }),
  } });
  try {
    h.window.location.hash = "#run";
    h.window.dispatchEvent(new h.window.HashChangeEvent("hashchange"));
    await settle();
    const form = requireAdminElement("form", "#run-command-form", h.document);
    const mode = requireAdminElement("select", "#command-target-mode", form);
    const picker = requireAdminElement("select", "#command-agent", form);
    const program = requireAdminElement("input", "#command-program", form);
    const args = requireAdminElement("input", "#command-args", form);
    const risk = requireAdminElement("input", '[name="confirm-risk"]', form);
    const summary = requireAdminElement("p", "#command-agent-summary", form);
    const refresh = requireAdminElement("button", "#refresh-controller", h.document);
    const submissions = () => h.calls.filter(call => call.path === "/api/jobs/command");
    const change = (/** @type {HTMLSelectElement} */ control, /** @type {string} */ value) => {
      control.value = value;
      control.dispatchEvent(new h.window.Event("change", { bubbles: true }));
    };
    const submit = async () => {
      requireAdminElement("button", 'button[type="submit"]', form).click();
      await settle();
    };

    program.value = "printf";
    args.value = "%s fleet-check";
    change(picker, agentA.id);
    risk.click();

    agents = [agentB, agentA];
    refresh.click();
    await settle();
    assert.equal(picker.value, agentA.id);
    assert(risk.checked);

    change(picker, agentB.id);
    await submit();
    assert.equal(submissions().length, 0);
    assert.equal(risk.checked, false);
    assert.match(summary.textContent, /Web.*agent-web-b.*Target changed.*confirm/i);
    assert.doesNotMatch(summary.textContent, /agent-web-a/);
    assert.equal(program.value, "printf");
    assert.equal(args.value, "%s fleet-check");

    refresh.click();
    await settle();
    assert.match(summary.textContent, /agent-web-b.*Target changed/i);
    risk.click();
    await submit();
    assert.equal(submissions().length, 1);
    const request = record(requestBody(submissions()[0].options));
    assert.deepEqual(request.target_agent_ids, [agentB.id]);
    assert.equal(request.program, "printf");
    assert.deepEqual(request.args, ["%s", "fleet-check"]);

    risk.checked = true;
    change(picker, "");
    assert.equal(risk.checked, false);
    change(picker, agentB.id);
    risk.checked = true;
    agents = [agentA];
    refresh.click();
    await settle();
    assert.equal(picker.value, "");
    assert.equal(risk.checked, false);
    change(picker, agentA.id);
    risk.checked = true;
    change(mode, "selector");
    assert.equal(risk.checked, false);
    risk.checked = true;
    change(mode, "agent");
    assert.equal(risk.checked, false);
    assert.equal(submissions().length, 1);
    assert.deepEqual(h.errors, []);
  } finally {
    await h.close();
  }
});
