/** @file Owner-scoped, body-free Catalog page reads; canonical mutations belong to explicit API commands. */
/** @typedef {import('./types/catalog.js').CatalogLevel} CatalogLevel */
/** @typedef {import('./types/catalog.js').CatalogItem} CatalogItem */
/** @typedef {import('./types/catalog.js').CatalogItems} CatalogItems */
/** @typedef {import('./types/catalog.js').CatalogPages} CatalogPages */
/** @type {readonly CatalogLevel[]} */
const LEVELS = ["sources", "revisions", "documents"];
const PAGE_LIMIT = 50;
const utf8 = new TextEncoder();
/** @template T @returns {import('./types/catalog.js').CatalogPage<T>} */
const initialPage = () => ({ phase: "idle", items: Object.freeze([]), after: undefined, nextAfter: null,
  pageNumber: 0, error: null, lastRequest: null });
/** @returns {CatalogPages} */
const initialPages = () => ({sources:initialPage(),revisions:initialPage(),documents:initialPage()});
/** @template T @param {import('./types/catalog.js').CatalogPage<T>} page */
const pageView = page => Object.freeze({phase:page.phase,items:page.items,hasNext:page.nextAfter!==null,pageNumber:page.pageNumber,error:page.error});

class CatalogReadError extends Error {
  constructor() { super("Catalog metadata could not be verified."); this.kind = "invalid_response"; }
}

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function isRecord(value) { return value!==null && typeof value==="object"; }
/** @param {unknown} value @param {string} key */
function field(value,key) { return isRecord(value)?value[key]:undefined; }
/** @param {unknown} value */
function text(value) {
  if (typeof value !== "string" || !value || value.includes("\0")) throw new CatalogReadError();
  return value;
}

/** @param {unknown} value */
function nullableText(value) { return value === null ? null : text(value); }
/** @template {CatalogLevel} L @param {L} level @param {Readonly<CatalogItems[L]>} item */
function key(level, item) {
  if(level==="sources" && "id" in item && typeof item.id==="string")return item.id;
  if(level==="revisions" && "commit" in item && typeof item.commit==="string")return item.commit;
  if(level==="documents" && "path" in item && typeof item.path==="string")return item.path;
  throw new CatalogReadError();
}
/** @param {string} a @param {string} b */
function compare(a, b) {
  const left = utf8.encode(a), right = utf8.encode(b);
  for (let i = 0; i < Math.min(left.length, right.length); i++) if (left[i] !== right[i]) return left[i] - right[i];
  return left.length - right.length;
}

/** Copies only the public metadata fields; list responses must never contain a document body. */
/** @template {CatalogLevel} L @overload @param {L} level @param {unknown} value @returns {Readonly<CatalogItems[L]>} */
/** @param {CatalogLevel} level @param {unknown} value */
function item(level, value) {
  if (!isRecord(value) || Array.isArray(value) || "body" in value) throw new CatalogReadError();
  if (level === "sources") return Object.freeze({ id: text(value.id), url: text(value.url),
    reference: text(value.reference), active_commit: nullableText(value.active_commit) });
  if (level === "revisions") {
    if ((value.state!=="fetching" && value.state!=="validating" && value.state!=="ready" && value.state!=="failed")
        || !(value.document_count === null || (typeof value.document_count==="number" && Number.isSafeInteger(value.document_count) && value.document_count >= 0))) throw new CatalogReadError();
    return Object.freeze({ commit: text(value.commit), state: value.state, document_count: value.document_count,
      failure: nullableText(value.failure) });
  }
  if (value.kind!=="runbook" && value.kind!=="policy") throw new CatalogReadError();
  return Object.freeze({ kind: value.kind, path: text(value.path), checksum: text(value.checksum) });
}

/** @template {CatalogLevel} L @param {L} level @param {unknown} value @param {import('./types/catalog.js').ReadPosition} request */
function parsePage(level, value, request) {
  if (!isRecord(value) || !Array.isArray(value.items) || value.items.length > PAGE_LIMIT) throw new CatalogReadError();
  const nextAfter = nullableText(value.next_after);
  if (nextAfter !== null && (!value.items.length || nextAfter === request.after)) throw new CatalogReadError();
  const items = Object.freeze(value.items.map((entry) => item(level, entry)));
  let prior = request.boundary;
  for (const entry of items) {
    const current = key(level, entry);
    if (prior !== null && compare(prior, current) >= 0) throw new CatalogReadError();
    prior = current;
  }
  return { items, nextAfter };
}

/** @param {unknown} error */
function failure(error) {
  const rawStatus=field(error,"status");
  const status = typeof rawStatus==="number" && Number.isInteger(rawStatus) ? rawStatus : null;
  const kind = error instanceof CatalogReadError ? "invalid_response" : field(error,"name") === "TimeoutError" ? "timeout"
    : status === 401 ? "authentication" : status === 403 ? "forbidden" : status === 404 ? "not_found"
    : status !== null ? "http" : "network";
  return Object.freeze({ kind, status, retryable: ["timeout", "network"].includes(kind) || (status !== null && status >= 500) });
}

/**
 * Owns one page per list and explicit parent/document selections. Reads never
 * mutate the catalog, execute work or fetch document bodies. Cursors stay private;
 * route/auth changes retire all requests, including effects that ignore abort.
 * The caller owns the component lifetime and must dispose it when unmounted.
 * @param {import('./types/catalog.js').CatalogExplorerOptions} options
 */
export function createCatalogExplorer({ api, onChange = () => {}, clock = globalThis }) {
  let pages = initialPages();
  /** @type {Record<CatalogLevel,import('./types/catalog.js').PendingRead|null>} */
  const pending = {sources:null,revisions:null,documents:null};
  let authGeneration = 0;
  let route = "", authenticated = false, active = false, disposed = false, viewFailed = false;
  let context = {}, sourceOwner = {}, revisionOwner = {};
  /** @type {Readonly<import('./types/catalog.js').CatalogSource>|null} */ let selectedSource=null;
  /** @type {Readonly<import('./types/catalog.js').CatalogRevision>|null} */ let selectedRevision=null;
  /** @type {Readonly<import('./types/catalog.js').CatalogDocument>|null} */ let selectedDocument=null;
  let selectionStale = false;

  /** @returns {Readonly<import('./types/catalog.js').CatalogSnapshot>} */
  function snapshot() {
    return Object.freeze({ active, selectedSource, selectedRevision, selectedDocument, selectionStale,
      selectedRevisionActive: Boolean(selectedRevision && selectedSource?.active_commit === selectedRevision.commit),
      sources:pageView(pages.sources),revisions:pageView(pages.revisions),documents:pageView(pages.documents) });
  }
  /** @param {CatalogLevel} level */
  function retire(level) {
    const request = pending[level]; pending[level] = null;
    if (request) { clock.clearTimeout(request.timer); request.controller.abort(new DOMException("Catalog read retired.", "AbortError")); }
  }
  /** @template {CatalogLevel} L @param {L} level */
  function failViewPage(level) {
    const page=pages[level];
    if(page.phase==="loading")pages[level]={...page,phase:"error",error:Object.freeze({kind:"view",status:null,retryable:false})};
  }
  function publish() {
    try { onChange(snapshot()); return true; }
    catch {
      viewFailed = true;
      for (const level of LEVELS) {
        retire(level);
        failViewPage(level);
      }
      return false;
    }
  }
  function clear() {
    for (const level of LEVELS) retire(level);
    pages = initialPages();
    context = {}; sourceOwner = {}; revisionOwner = {};
    selectedSource = null; selectedRevision = null; selectedDocument = null; selectionStale = false;
  }

  /** @template {CatalogLevel} L @param {L} level @param {{next?:boolean,retry?:boolean}} [options] */
  async function load(level, { next = false, retry = false } = {}) {
    if (!LEVELS.includes(level)) throw new TypeError("Unknown catalog list.");
    if (!active || disposed || viewFailed || (level !== "sources" && !selectedSource) || (level === "documents" && !selectedRevision)) return;
    const prior = pages[level];
    if (next && (pending[level] || prior.phase !== "ready" || prior.nextAfter === null)) return;
    const last=prior.items.at(-1);
    const position = retry && prior.lastRequest ? prior.lastRequest : {
      after: next && prior.nextAfter!==null ? prior.nextAfter : undefined,
      boundary: next && last ? key(level, last) : null,
      pageNumber: next ? prior.pageNumber + 1 : 1,
    };
    retire(level);
    const controller = new AbortController();
    const request = { controller, timer: clock.setTimeout(() => controller.abort(new DOMException("Catalog read timed out.", "TimeoutError")), 10000),
      context, sourceOwner, revisionOwner, position };
    pending[level] = request;
    pages[level] = { ...prior, phase: "loading", error: null, lastRequest: position };
    const current = () => active && !disposed && pending[level] === request && context === request.context
      && (level === "sources" || sourceOwner === request.sourceOwner)
      && (level !== "documents" || revisionOwner === request.revisionOwner);
    if (!publish() || !current()) return;
    let onAbort = () => {};
    const canceled = new Promise((_, reject) => {
      onAbort = () => reject(controller.signal.reason);
      controller.signal.addEventListener("abort", onAbort, { once: true });
    });
    try {
      const options = { limit: PAGE_LIMIT, after: position.after, signal: controller.signal };
      let work;
      if(level==="sources")work=api.listCatalogSources(options);
      else {
        if(!selectedSource)return;
        if(level==="revisions")work=api.listCatalogRevisions(selectedSource.id,options);
        else {if(!selectedRevision)return;work=api.listCatalogDocuments(selectedSource.id,selectedRevision.commit,options);}
      }
      const response = await Promise.race([work, canceled]);
      if (!current()) return;
      const result = parsePage(level, response, position);
      pages[level] = { ...pages[level], ...result, phase: "ready", after: position.after,
        pageNumber: position.pageNumber, error: null };
      if (level === "sources" && selectedSource) {
        const selectedId=selectedSource.id;
        const latest = pages.sources.items.find((entry) => entry.id === selectedId);
        if (latest) { selectionStale ||= latest.active_commit !== selectedSource.active_commit; selectedSource = latest; }
      }
      publish();
    } catch (error) {
      if (current()) { pages[level] = { ...pages[level], phase: "error", error: failure(error) }; publish(); }
    } finally {
      clock.clearTimeout(request.timer);
      controller.signal.removeEventListener("abort", onAbort);
      if (pending[level] === request) pending[level] = null;
    }
  }
  return {
    /** @param {import('./types/catalog.js').CatalogContext} next */
    async setContext(next) {
      if (disposed || (route === next.route && authenticated === next.authenticated && authGeneration === (next.authGeneration ?? 0))) return;
      clear(); viewFailed = false; authGeneration = next.authGeneration ?? 0; route = next.route; authenticated = next.authenticated;
      active = authenticated && ["runbooks", "policies"].includes(route);
      if (publish() && active) await load("sources");
    },
    load,
    /** @param {string} id */
    async selectSource(id) {
      if (!active || disposed || viewFailed) return;
      const chosen = pages.sources.items.find((entry) => entry.id === id); if (!chosen) return;
      sourceOwner = {}; revisionOwner = {}; retire("revisions"); retire("documents");
      pages.revisions = initialPage(); pages.documents = initialPage();
      selectedSource = chosen; selectedRevision = null; selectedDocument = null; selectionStale = false;
      if (publish()) await load("revisions");
    },
    /** @param {string} commit */
    async selectRevision(commit) {
      if (!active || disposed || viewFailed) return;
      const chosen = pages.revisions.items.find((entry) => entry.commit === commit); if (!chosen) return;
      revisionOwner = {}; retire("documents"); pages.documents = initialPage();
      selectedRevision = chosen; selectedDocument = null; selectionStale = false;
      if (publish()) await load("documents");
    },
    /** @param {string} path */
    selectDocument(path) {
      if (!active || disposed || viewFailed) return;
      const chosen = pages.documents.items.find((entry) => entry.path === path); if (!chosen) return;
      selectedDocument = chosen; publish();
    },
    getSnapshot: snapshot,
    dispose() { disposed = true; active = false; clear(); },
  };
}
