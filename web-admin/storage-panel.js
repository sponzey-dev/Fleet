/** @file Semantic read-only storage presentation; no fetch, persistence, admission decision or Agent liveness inference. */
import { formatStorageBytes, formatStorageGrowth, formatStorageTime } from "./storage-view.js";
/** @typedef {import('./types/storage.js').StoragePanelState} StoragePanelState */
/** @typedef {import('./types/storage.js').StoragePanelOptions} StoragePanelOptions */
/** @type {Readonly<Record<import('./types/storage.js').StorageState,string>>} */
const STATE_LABELS=Object.freeze({normal:"Normal",warning:"Warning",blocked:"Blocked",unknown:"Unknown",stale:"Stale"});
/** @type {Readonly<Record<string,string>>} */
const COMPONENT_LABELS=Object.freeze({controller_database:"Database",controller_wal:"Database WAL",controller_shm:"Database shared memory",artifacts:"Artifacts",agent_journal:"Report journal",agent_rollback_journal:"Journal rollback file",agent_nonce:"Replay protection log"});
/** @type {Readonly<Record<import('./types/storage.js').StorageReadError,string>>} */
const ERRORS=Object.freeze({unavailable:"Storage could not be loaded. Refresh to try again.",invalid:"Storage reporting is unavailable for this response.",authentication:"Sign in to view storage.",forbidden:"Storage access is not available to this account.",unsupported:"Storage reporting is unavailable on this server.",timed_out:"Storage did not respond in time. Refresh to try again."});
/** @param {string} text */
function escape(text) {return text.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll('"',"&quot;").replaceAll("'","&#39;");}
/** @param {string|null} value */
function issue(value) {return value===null?"":value.replaceAll("_"," ");}
/** @param {string} id */
function label(id) {return COMPONENT_LABELS[id]||id.replaceAll("_"," ");}
/** @param {string|null} ms */
function time(ms) {return `<span class="storage-time"${ms===null?"":` title="UTC milliseconds: ${escape(ms)}"`}>${escape(formatStorageTime(ms))}</span>`;}
/** @param {string|null} value */
function count(value) {return value===null?"Unknown":BigInt(value).toLocaleString("en-US");}

/** Escapes all text and renders only validated views or classified read phases.
 * @param {StoragePanelState} read @param {StoragePanelOptions} options
 */
export function renderStoragePanel(read,{scope,title,expanded=false}) {
  if(scope!=="controller"&&scope!=="agent")throw new Error("Storage view purpose mismatch.");
  const heading=`storage-${scope}-heading`;
  const view=read.diagnostic;
  const message=read.phase==="unauthenticated"?"Authenticate to view storage.":read.phase==="loading"?"Loading storage observation…":read.phase==="empty"?"No storage observation yet.":read.phase==="error"?ERRORS[read.error||"unavailable"]:"Storage has not been loaded.";
  if(!view||read.phase==="error"||read.phase==="unauthenticated")return `<section class="storage-panel" aria-labelledby="${heading}" data-load-phase="${escape(read.phase)}"><div class="storage-heading"><h3 id="${heading}">${escape(title)}</h3></div><p class="storage-empty" role="status" aria-live="polite">${escape(message)}</p></section>`;
  if(view.scope!==scope)throw new Error("Storage view purpose mismatch.");
  const state=STATE_LABELS[view.state];
  const reason=view.reason===null?"":`<p class="storage-reason">${escape(issue(view.reason))}</p>`;
  const volumes=view.volumes.length?view.volumes.map(volume=>`<div class="storage-volume"><small>Available / total · ${escape(volume.id)}</small><strong class="storage-number">${escape(formatStorageBytes(volume.availableBytes))} <span>/ ${escape(formatStorageBytes(volume.totalBytes))}</span></strong></div>`).join(""):'<p class="storage-empty">Physical capacity is unknown.</p>';
  const unavailableLocations=view.locations.filter(location=>location.issue!==null).map(location=>`<li>${escape(label(location.id))}: ${escape(issue(location.issue))}</li>`).join("");
  const policy=view.policy===null?"":`<div class="storage-policy"><span>Block threshold <strong>${escape(formatStorageBytes(view.policy.blockBytes))}</strong></span><span>Warning threshold <strong>${escape(formatStorageBytes(view.policy.warnBytes))}</strong></span></div>`;
  const rows=view.components.map(component=>`<tr><th scope="row">${escape(label(component.id))}<small>${escape(component.present===null?"Not observed":component.present?component.completeness==="partial"?"Partial usage":"Present":"Not present")}${component.issue===null?"":` · ${escape(issue(component.issue))}`}</small></th><td class="storage-number">${escape(formatStorageBytes(component.logicalBytes))}</td><td class="storage-number">${escape(formatStorageBytes(component.allocatedBytes))}</td><td><span>${escape(formatStorageGrowth(component.logicalGrowth))}</span><small>Allocated: ${escape(formatStorageGrowth(component.allocatedGrowth))}</small></td></tr>`).join("");
  const journal=view.logicalJournal;
  const logical=scope!=="agent"?"":journal===null?'<div class="storage-journal"><h4>Logical report journal</h4><p class="storage-empty">No logical accounting observation.</p></div>':`<div class="storage-journal"><h4>Logical report journal</h4><dl class="storage-readouts"><div><dt>Reports used / limit</dt><dd class="storage-number">${escape(count(journal.usedReports))} / ${escape(count(journal.limitReports))}</dd></div><div><dt>Bytes used / limit</dt><dd class="storage-number">${escape(formatStorageBytes(journal.usedBytes))} / ${escape(formatStorageBytes(journal.limitBytes))}</dd></div><div><dt>Final-result reserve</dt><dd>${escape(count(journal.finalReserveReports))} reports · ${escape(formatStorageBytes(journal.finalReserveBytes))}</dd></div></dl><p class="storage-asof">Accounting observed ${time(journal.observedAtMs)}${journal.issue===null?"":` · ${escape(issue(journal.issue))}`}</p></div>`;
  return `<section class="storage-panel" aria-labelledby="${heading}" data-load-phase="${escape(read.phase)}">
    <div class="storage-heading"><h3 id="${heading}">${escape(title)}</h3><span class="storage-state" role="status" aria-live="polite" aria-atomic="true" data-state="${escape(view.state)}">${escape(state)}</span></div>
    ${reason}<p class="storage-asof">Capacity observed ${time(view.capacityObservedAtMs)}${read.phase==="loading"?' · Refreshing…':""}</p>
    <div class="storage-physical"><h4>Physical storage</h4><div class="storage-volumes">${volumes}</div>${unavailableLocations?`<ul class="storage-issues">${unavailableLocations}</ul>`:""}${policy}</div>
    ${logical}<details class="storage-details"${expanded?" open":""}><summary>Storage usage and change</summary><p class="storage-asof">${escape(view.completeness==="partial"?"Partial usage":"Complete usage")} · ${escape(issue(view.usageFreshness))} · Observed ${time(view.usageObservedAtMs)}</p><div class="storage-table-scroll" tabindex="0" role="region" aria-label="Fleet storage usage"><table><caption>Fleet-managed storage usage</caption><thead><tr><th scope="col">Component</th><th scope="col">Length</th><th scope="col">Allocated</th><th scope="col">Change / interval</th></tr></thead><tbody>${rows}</tbody></table></div></details>
    <p class="storage-note">Last reported observations. Every new execution uses its own fresh local storage check.</p>
  </section>`;
}

/** Owns one stable DOM host's expansion/focus; publication ownership stays with
 * the caller. No request or canonical state is started by a DOM update.
 * @param {HTMLElement} container @param {StoragePanelOptions} options
 */
export function createStoragePanel(container,options) {
  let expanded=false,disposed=false,lastHtml="";
  return {
    /** @param {StoragePanelState} read */
    update(read) {
      if(disposed)return;
      const previous=container.querySelector("details"),summary=container.querySelector("summary");
      const scroller=container.querySelector(".storage-table-scroll"),active=container.ownerDocument.activeElement;
      const focusTarget=summary!==null&&active===summary?"summary":scroller!==null&&active===scroller?".storage-table-scroll":null;
      const scrollLeft=scroller?.scrollLeft||0;
      if(read.phase==="idle"||read.phase==="unauthenticated")expanded=false;else if(previous)expanded=previous.open;
      const html=renderStoragePanel(read,{...options,expanded});if(html===lastHtml)return;
      container.innerHTML=html;lastHtml=html;
      const nextScroller=container.querySelector(".storage-table-scroll");if(nextScroller)nextScroller.scrollLeft=scrollLeft;
      if(focusTarget){const next=container.querySelector(focusTarget),window=container.ownerDocument.defaultView;if(window&&next instanceof window.HTMLElement)next.focus({preventScroll:true});else {const section=container.querySelector("section");if(section){section.tabIndex=-1;section.focus({preventScroll:true});}}}
    },
    dispose(){disposed=true;lastHtml="";container.replaceChildren();},
  };
}
