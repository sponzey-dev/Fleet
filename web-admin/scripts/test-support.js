/** @file Small Node-only verification ports; no live network, storage or credentials. */
import assert from "node:assert/strict";

/** Creates a controlled settlement with an explicit response type when the port requires one.
 * @template [T=unknown]
 */
export function deferred() {
  /** @type {((value:T)=>void)|undefined} */ let complete;
  /** @type {((reason?:unknown)=>void)|undefined} */ let fail;
  /** @type {Promise<T>} */
  const promise=new Promise((resolve,reject)=>{complete=resolve;fail=reject;});
  return {promise,
    /** @param {T} value */
    resolve(value) { assert(complete,"Promise executor must initialize its resolver"); complete(value); },
    /** @param {unknown} [reason] */
    reject(reason) { assert(fail,"Promise executor must initialize its rejection"); fail(reason); },
  };
}

/** @param {number} status @param {unknown} [body] @returns {import('../types/api.js').ClientResponse} */
export function httpResponse(status,body={}) {
  return {ok:status>=200&&status<300,status,json:async()=>body};
}

/** @param {unknown} value @returns {value is Record<string,unknown>} */
function isRecord(value) { return value!==null&&typeof value==="object"&&!Array.isArray(value); }

/** Narrows a fixture response before inspecting individual fields. @param {unknown} value */
export function record(value) {
  assert(isRecord(value),"Expected an object fixture response");
  return value;
}

/** Reads only the metadata used by snapshot/client verification; never trusts JSON's implicit any.
 * @param {unknown} value
 */
export function apiSchema(value) {
  assert(isRecord(value),"API snapshot must be an object");
  const version=value.schema_version,endpoints=value.endpoints;
  assert(typeof version==="string"&&Array.isArray(endpoints),"API snapshot must define a version and endpoints");
  return {schema_version:version,endpoints:endpoints.map(value=>{
    assert(isRecord(value),"API snapshot endpoint must be an object");
    const {name,method,path,authentication,deprecated}=value;
    assert(typeof name==="string"&&name.length>0&&typeof method==="string"&&method.length>0&&typeof path==="string"&&path.length>0,"API snapshot endpoint metadata must be complete");
    assert(authentication===undefined||typeof authentication==="string","API snapshot authentication must be text");
    assert(deprecated===undefined||typeof deprecated==="boolean","API snapshot deprecated must be boolean");
    return {name,method,path,...(authentication===undefined?{}:{authentication}),...(deprecated===undefined?{}:{deprecated})};
  })};
}

/** Requires an actual fixture observation before inspecting its fields.
 * @template T @param {T|null|undefined} value @returns {T}
 */
export function requiredValue(value) {
  assert(value!==null&&value!==undefined,"Expected a present fixture observation");
  return value;
}

/** Verifies actual JSON encoding before a request-body assertion.
 * @param {import('../types/api.js').ClientRequestInit} options @returns {unknown}
 */
export function requestBody(options) {
  assert(typeof options.body==="string","Expected a JSON text request body");
  return JSON.parse(options.body);
}
