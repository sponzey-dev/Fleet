/** @file Strict HTTP diagnostic to immutable view projection; formatting never derives admission or Agent liveness. */
/** @typedef {import('./types/storage.js').StorageDiagnosticView} StorageDiagnosticView */
/** @typedef {import('./types/storage.js').StorageScope} StorageScope */
/** @typedef {import('./types/storage.js').StorageState} StorageState */
/** @typedef {import('./types/storage.js').StorageReason} StorageReason */
/** @typedef {import('./types/storage.js').StorageIssue} StorageIssue */
/** @typedef {import('./types/storage.js').StorageQuality} StorageQuality */
/** @typedef {import('./types/storage.js').StorageGrowthView} StorageGrowthView */
const MAX_U64=18446744073709551615n;
/** @type {readonly StorageState[]} */ const STATES=Object.freeze(["normal","warning","blocked","unknown","stale"]);
/** @type {readonly StorageReason[]} */ const REASONS=Object.freeze(["low_space","unavailable","stale","invalid_time","invalid_observation","unsupported"]);
/** @type {readonly StorageIssue[]} */ const ISSUES=Object.freeze(["unavailable","permission_denied","missing_path","unsafe_path","unsupported","invalid_capacity","timed_out","budget_exceeded","changed_during_probe"]);
/** @type {readonly StorageQuality[]} */ const QUALITIES=Object.freeze(["complete","partial"]);

function invalid() {return new Error("Storage diagnostic is invalid or unsupported.");}
/** @param {unknown} value @returns {value is Record<string,unknown>} */
function isRecord(value) {return value!==null&&typeof value==="object"&&!Array.isArray(value)&&(Object.getPrototypeOf(value)===Object.prototype||Object.getPrototypeOf(value)===null);}
/** @param {unknown} value @param {readonly string[]} keys */
function object(value,keys) {if(!isRecord(value)||Object.keys(value).length!==keys.length||keys.some(key=>!Object.hasOwn(value,key)))throw invalid();return value;}
/** @template {string} T @param {unknown} value @param {readonly T[]} choices @returns {T} */
function choice(value,choices) {const selected=choices.find(item=>item===value);if(selected===undefined)throw invalid();return selected;}
/** @param {unknown} value */
function decimal(value) {if(typeof value!=="string"||value.length>20||!/^(0|[1-9][0-9]*)$/.test(value)||BigInt(value)>MAX_U64)throw invalid();return value;}
/** @param {unknown} value */
function optionalDecimal(value) {return value===null?null:decimal(value);}
/** @param {unknown} value */
function signed(value) {if(typeof value!=="string"||value.length>21||!/^(0|-?[1-9][0-9]*)$/.test(value)||BigInt(value)<-MAX_U64||BigInt(value)>MAX_U64)throw invalid();return value;}
/** @param {unknown} value */
function optionalIssue(value) {return value===null?null:choice(value,ISSUES);}
/** @param {unknown} value @param {unknown} rawReason */
function stateAndReason(value,rawReason) {
  const state=choice(value,STATES),reason=rawReason===null?null:choice(rawReason,REASONS);
  if((state==="normal"||state==="warning")?reason!==null:state==="blocked"?reason!=="low_space":state==="stale"?reason!=="stale":!["unavailable","invalid_time","invalid_observation","unsupported"].some(v=>v===reason))throw invalid();
  return {state,reason};
}
/** @param {unknown} value @param {number} max @returns {unknown[]} */
function array(value,max) {if(!Array.isArray(value)||value.length>max)throw invalid();return value;}
/** @param {unknown} value @returns {StorageGrowthView} */
function growth(value) {
  const item=object(value,["state","reason","delta_bytes","elapsed_ms"]);
  const state=choice(item.state,/** @type {const} */(["measured","unknown"]));
  if(state==="measured") {if(item.reason!==null)throw invalid();const elapsedMs=decimal(item.elapsed_ms);if(BigInt(elapsedMs)===0n)throw invalid();return Object.freeze({state,reason:null,deltaBytes:signed(item.delta_bytes),elapsedMs});}
  if(item.delta_bytes!==null||item.elapsed_ms!==null)throw invalid();
  return Object.freeze({state,reason:choice(item.reason,/** @type {const} */(["first_sample","series_changed","incomplete","invalid_time"])),deltaBytes:null,elapsedMs:null});
}
/** @param {unknown} value @param {StorageState} state @returns {import('./types/storage.js').StoragePolicyView|null} */
function policy(value,state) {
  if(value===null) {if(state!=="unknown")throw invalid();return null;}
  const item=object(value,["block_bytes","warn_bytes","sample_interval_ms","display_max_age_ms","admission_max_age_ms"]);
  const result={blockBytes:decimal(item.block_bytes),warnBytes:decimal(item.warn_bytes),sampleIntervalMs:decimal(item.sample_interval_ms),displayMaxAgeMs:decimal(item.display_max_age_ms),admissionMaxAgeMs:decimal(item.admission_max_age_ms)};
  if(BigInt(result.blockBytes)===0n||BigInt(result.blockBytes)>=BigInt(result.warnBytes)||result.sampleIntervalMs!=="15000"||result.displayMaxAgeMs!=="45000"||result.admissionMaxAgeMs!=="1000")throw invalid();
  return Object.freeze(result);
}
/** Validates only this purpose's bounded HTTP metadata; returned state/reason comes from the API.
 * @param {unknown} value @param {StorageScope} scope @returns {StorageDiagnosticView}
 */
export function parseStorageDiagnostic(value,scope) {
  if(scope!=="controller"&&scope!=="agent")throw invalid();
  const item=object(value,["profile","scope","sequence","state","reason","completeness","capacity_observed_at_ms","usage_observed_at_ms","capacity_elapsed_ms","usage_elapsed_ms","usage_freshness","policy","volumes","locations","components","logical_journal"]);
  let size;try{size=JSON.stringify(item).length;}catch{throw invalid();}if(size>16384||item.scope!==scope)throw invalid();
  const {state,reason}=stateAndReason(item.state,item.reason);
  /** @type {'fleet_storage_v1'|null} */ let profile=null;
  if(item.profile==="fleet_storage_v1")profile="fleet_storage_v1";else if(!(scope==="agent"&&item.profile===null&&state==="unknown"))throw invalid();
  /** @type {Set<string>} */ const seen=new Set();
  const volumes=array(item.volumes,8).map(value=>{
    const item=object(value,["id","total_bytes","available_bytes","observed_at_ms","state","reason"]);
    if(typeof item.id!=="string"||!/^volume-[1-8]$/.test(item.id)||seen.has(item.id))throw invalid();seen.add(item.id);
    const totalBytes=decimal(item.total_bytes),availableBytes=decimal(item.available_bytes);if(BigInt(availableBytes)>BigInt(totalBytes))throw invalid();
    return Object.freeze({id:item.id,totalBytes,availableBytes,observedAtMs:optionalDecimal(item.observed_at_ms),...stateAndReason(item.state,item.reason)});
  });
  const locationNames=scope==="controller"?["controller_database","controller_artifacts"]:["agent_journal","agent_nonce"];
  /** @type {Set<string>} */ const locationIds=new Set();
  const locations=array(item.locations,2).map(value=>{
    const item=object(value,["id","volume_id","issue"]),id=choice(item.id,locationNames),issue=optionalIssue(item.issue);
    if(locationIds.has(id))throw invalid();locationIds.add(id);
    /** @type {string|null} */ let volumeId=null;
    if(typeof item.volume_id==="string"&&seen.has(item.volume_id)&&issue===null)volumeId=item.volume_id;
    else if(!(item.volume_id===null&&issue!==null&&state!=="normal"&&state!=="warning"))throw invalid();
    return Object.freeze({id,volumeId,issue});
  });
  if(locations.length!==2)throw invalid();
  const componentNames=scope==="controller"?["controller_database","controller_wal","controller_shm","artifacts"]:["agent_journal","agent_rollback_journal","agent_nonce"];
  seen.clear();
  const components=array(item.components,16).map(value=>{
    const item=object(value,["id","present","logical_bytes","allocated_bytes","completeness","entries_observed","issue","logical_growth","allocated_growth"]),id=choice(item.id,componentNames);
    if(seen.has(id)||!(item.present===null||typeof item.present==="boolean"))throw invalid();seen.add(id);
    const logicalBytes=optionalDecimal(item.logical_bytes),allocatedBytes=optionalDecimal(item.allocated_bytes),completeness=choice(item.completeness,QUALITIES),entriesObserved=optionalDecimal(item.entries_observed);
    if((entriesObserved!==null&&BigInt(entriesObserved)>1024n)||(completeness==="partial"&&(logicalBytes!==null||allocatedBytes!==null)))throw invalid();
    return Object.freeze({id,present:item.present,logicalBytes,allocatedBytes,completeness,entriesObserved,issue:optionalIssue(item.issue),logicalGrowth:growth(item.logical_growth),allocatedGrowth:growth(item.allocated_growth)});
  });
  if(components.length!==componentNames.length)throw invalid();
  /** @type {import('./types/storage.js').StorageJournalView|null} */ let logicalJournal=null;
  if(item.logical_journal!==null) {
    if(scope!=="agent")throw invalid();
    const itemJournal=object(item.logical_journal,["observed_at_ms","used_reports","used_bytes","limit_reports","limit_bytes","final_reserve_reports","final_reserve_bytes","issue"]);
    const journal={observedAtMs:optionalDecimal(itemJournal.observed_at_ms),usedReports:optionalDecimal(itemJournal.used_reports),usedBytes:optionalDecimal(itemJournal.used_bytes),limitReports:decimal(itemJournal.limit_reports),limitBytes:decimal(itemJournal.limit_bytes),finalReserveReports:decimal(itemJournal.final_reserve_reports),finalReserveBytes:decimal(itemJournal.final_reserve_bytes),issue:optionalIssue(itemJournal.issue)};
    if((journal.usedReports!==null)!==(journal.usedBytes!==null)||(journal.usedReports!==null)!==(journal.issue===null)||BigInt(journal.finalReserveReports)>BigInt(journal.limitReports)||BigInt(journal.finalReserveBytes)>BigInt(journal.limitBytes))throw invalid();logicalJournal=Object.freeze(journal);
  }
  return Object.freeze({profile,scope,sequence:optionalDecimal(item.sequence),state,reason,completeness:choice(item.completeness,QUALITIES),capacityObservedAtMs:optionalDecimal(item.capacity_observed_at_ms),usageObservedAtMs:optionalDecimal(item.usage_observed_at_ms),capacityElapsedMs:optionalDecimal(item.capacity_elapsed_ms),usageElapsedMs:optionalDecimal(item.usage_elapsed_ms),usageFreshness:choice(item.usage_freshness,/** @type {const} */(["fresh","stale","unknown","invalid_time"])),policy:policy(item.policy,state),volumes:Object.freeze(volumes),locations:Object.freeze(locations),components:Object.freeze(components),logicalJournal});
}

/** Exact byte counts; null stays unknown. @param {string|null} value */
export function formatStorageBytes(value) {return value===null?"Unknown":`${BigInt(decimal(value)).toLocaleString("en-US")} B`;}
/** UTC display with a checked calendar range; the original ms string remains in the view. @param {string|null} value */
export function formatStorageTime(value) {if(value===null)return "Not observed";const ms=BigInt(decimal(value));if(ms>8640000000000000n)return "Time unavailable";return new Date(Number(ms)).toISOString().replace("T"," ").replace("Z"," UTC");}
/** Byte difference and interval, without floating point rates. @param {StorageGrowthView} value */
export function formatStorageGrowth(value) {
  if(value.state==="unknown")return `Unknown (${value.reason===null?"incomplete":value.reason.replaceAll("_"," ")})`;
  if(value.deltaBytes===null||value.elapsedMs===null)throw invalid();
  const delta=BigInt(signed(value.deltaBytes));return `${delta>0n?"+":""}${delta.toLocaleString("en-US")} B / ${BigInt(decimal(value.elapsedMs)).toLocaleString("en-US")} ms`;
}
