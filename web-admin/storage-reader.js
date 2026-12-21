/** @file One active storage-purpose read and one timer, isolated by route/auth/Agent context. No canonical state or credentials are retained. */
import { ApiHttpError } from "./api-client.js";
import { parseStorageDiagnostic } from "./storage-view.js";
/** @typedef {import('./types/storage.js').StoragePanelState} StoragePanelState */
/** @typedef {import('./types/storage.js').StorageReadContext} StorageReadContext */
/** @typedef {import('./types/ui-clock.js').TimerHandle} TimerHandle */
/** @typedef {{controller:AbortController,deadline:TimerHandle|null,done:Promise<void>,epoch:number,agentId:string,started:number,timedOut:boolean}} StorageReadRequest */
const REQUEST_MS=10000,POLL_MS=15000;
/** @type {import('./types/storage.js').StorageReaderClock} */
const browserClock={now:()=>Date.now(),setTimeout:(fn,ms)=>globalThis.setTimeout(fn,ms),clearTimeout:id=>globalThis.clearTimeout(id)};
class UnsupportedStorage extends Error {}

/** Context changes cancel and clear before a new owner can publish. Refreshes
 * coalesce; only visible active contexts poll. A timed-out/ignored late request
 * cannot publish, and permanent contract/permission failures require refresh.
 * @param {{scope:import('./types/storage.js').StorageScope,api:import('./types/storage.js').StorageReadApi,onChange?:(view:StoragePanelState)=>void,clock?:import('./types/storage.js').StorageReaderClock}} options
 */
export function createStorageReader({scope,api,onChange=()=>{},clock=browserClock}) {
  if(scope!=="controller"&&scope!=="agent")throw new Error("Unsupported storage read purpose.");
  /** @type {StorageReadContext} */ let context={route:"",authenticated:false,authGeneration:0,agentId:""};
  /** @type {StoragePanelState} */ let snapshot=Object.freeze({phase:"unauthenticated",diagnostic:null,error:null});
  let epoch=0,disposed=false;
  /** @type {{handle:TimerHandle,owner:object}|null} */ let poll=null;
  /** @type {StorageReadRequest|null} */ let pending=null;
  function active() {return !disposed&&context.authenticated&&(scope==="controller"?context.route==="overview":context.route==="agents"&&Boolean(context.agentId));}
  function invalidate() {
    epoch++;if(poll!==null)clock.clearTimeout(poll.handle);poll=null;
    const old=pending;pending=null;
    if(old){if(old.deadline!==null)clock.clearTimeout(old.deadline);old.controller.abort();}
  }
  /** @param {StoragePanelState} next */
  function publish(next) {
    snapshot=Object.freeze(next);
    try {onChange(snapshot);} catch {
      // A broken renderer must not keep a hidden poll/request alive or claim
      // success. Report once without raw errors, response bodies or stack data.
      snapshot=Object.freeze({phase:"error",diagnostic:null,error:"unavailable"});
      disposed=true;invalidate();console.error("Storage view could not be updated.");
    }
  }
  /** @param {StorageReadRequest} owner */
  function current(owner) {return active()&&pending===owner&&owner.epoch===epoch;}
  /** @param {unknown} raw @param {string} agentId */
  function decode(raw,agentId) {
    if(scope==="controller")return parseStorageDiagnostic(raw,"controller");
    if(raw===null)return null;
    if(!raw||typeof raw!=="object"||!("agent_id" in raw)||raw.agent_id!==agentId||!("body" in raw)||!raw.body||typeof raw.body!=="object")throw new Error("Storage purpose mismatch.");
    if(!("fleet_storage" in raw.body))throw new UnsupportedStorage();
    return parseStorageDiagnostic(raw.body.fleet_storage,"agent");
  }
  /** @param {StorageReadRequest} owner @returns {Promise<void>} */
  async function read(owner) {
    let received=false,retry=false;
    const signal=owner.controller.signal;
    /** @type {(()=>void)|null} */ let onAbort=null;
    const canceled=new Promise((_,reject)=>{
      onAbort=()=>reject(new DOMException("Storage read canceled.","AbortError"));
      if(signal.aborted)onAbort();else signal.addEventListener("abort",onAbort,{once:true});
    });
    try {
      const value=await Promise.race([Promise.resolve().then(()=>{
        signal.throwIfAborted();return scope==="controller"?api.getStorageStatus({signal}):api.getLatestMetrics(owner.agentId,{signal});
      }),canceled]);
      if(!current(owner))return;
      const elapsed=clock.now()-owner.started;
      if(!Number.isFinite(elapsed)||elapsed<0||elapsed>=REQUEST_MS){owner.timedOut=true;owner.controller.abort();throw new Error("Storage deadline exceeded.");}
      received=true;
      const diagnostic=decode(value,owner.agentId);
      retry=true;publish({phase:diagnostic===null?"empty":"ready",diagnostic,error:null});
    } catch(error) {
      if(!current(owner))return;
      /** @type {import('./types/storage.js').StorageReadError} */ let code="unavailable";
      if(owner.timedOut)code="timed_out";
      else if(error instanceof ApiHttpError)code=error.status===401?"authentication":error.status===403?"forbidden":error.status===404?"unsupported":"unavailable";
      else if(error instanceof UnsupportedStorage)code="unsupported";
      else if(received)code="invalid";
      retry=code==="unavailable"||code==="timed_out";
      publish({phase:"error",diagnostic:null,error:code});
    } finally {
      if(onAbort)signal.removeEventListener("abort",onAbort);
      if(owner.deadline!==null)clock.clearTimeout(owner.deadline);
      if(pending===owner){pending=null;if(retry&&active()){
        const ticket={};
        poll={owner:ticket,handle:clock.setTimeout(()=>{
          if(poll?.owner!==ticket||owner.epoch!==epoch||!active())return;
          poll=null;void refresh();
        },POLL_MS)};
      }}
    }
  }
  function refresh() {
    if(!active())return Promise.resolve();
    if(pending)return pending.done;
    if(poll!==null)clock.clearTimeout(poll.handle);poll=null;
    /** @type {StorageReadRequest} */
    const owner={controller:new AbortController(),deadline:null,done:Promise.resolve(),epoch,agentId:context.agentId||"",started:clock.now(),timedOut:false};
    pending=owner;
    owner.done=Promise.resolve().then(()=>read(owner));
    owner.deadline=clock.setTimeout(()=>{owner.timedOut=true;owner.controller.abort();},REQUEST_MS);
    publish({phase:"loading",diagnostic:snapshot.diagnostic,error:null});
    return owner.done;
  }
  return {
    /** Returns whether a changed context became active; the caller starts refresh explicitly. @param {StorageReadContext} next */
    setContext(next) {
      if(disposed)return false;
      if(context.route===next.route&&context.authenticated===next.authenticated&&context.authGeneration===next.authGeneration&&(context.agentId||"")===(next.agentId||""))return false;
      invalidate();context={route:next.route,authenticated:next.authenticated,authGeneration:next.authGeneration,agentId:next.agentId||""};
      publish({phase:context.authenticated?"idle":"unauthenticated",diagnostic:null,error:null});
      return active();
    },
    refresh,
    getSnapshot:()=>snapshot,
    dispose(){if(disposed)return;disposed=true;invalidate();snapshot=Object.freeze({phase:"idle",diagnostic:null,error:null});},
  };
}
