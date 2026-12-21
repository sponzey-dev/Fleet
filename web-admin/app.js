/** @file Static Admin views and explicit API effects; observation never writes Job state. */
import { createApiClient, normalizeAdminToken } from "./api-client.js";
import { createAdminAccounts } from "./admin-accounts.js";
import { createJobObserver, classifyJobReadFailure, parseObservedJob } from "./job-observer.js";
import { createJobOutputReader } from "./job-output-reader.js";
import { createCatalogExplorer } from "./catalog-explorer.js";
import { createCatalogActions } from "./catalog-actions.js";
import { createCatalogJobSubmission } from "./catalog-job.js";
import { createStorageReader } from "./storage-reader.js";
import { createStoragePanel } from "./storage-panel.js";

/** @typedef {import('./types/admin-view.js').AgentView} AgentView */
/** @typedef {import('./types/admin-view.js').JobView} JobView */
/** @typedef {import('./types/admin-view.js').TargetView} TargetView */
/** @typedef {import('./types/admin-view.js').ArtifactView} ArtifactView */
/** @typedef {import('./types/admin-view.js').OutputChunkView} OutputChunkView */
/** @typedef {import('./types/admin-view.js').AuditView} AuditView */
/** @typedef {import('./types/admin-view.js').ApprovalView} ApprovalView */
/** @typedef {import('./types/admin-view.js').RemediationView} RemediationView */
/** @typedef {import('./types/admin-view.js').PolicyView} PolicyView */
/** @typedef {import('./types/admin-view.js').PolicyAssignmentView} PolicyAssignmentView */
/** @typedef {import('./types/admin-view.js').EnrollmentTokenView} EnrollmentTokenView */
/** @typedef {import('./types/admin-view.js').CreatedEnrollmentView} CreatedEnrollmentView */
/** @typedef {import('./types/admin-view.js').TelemetryBody} TelemetryBody */
/** @typedef {import('./types/admin-view.js').SnapshotView} SnapshotView */
/** @typedef {import('./types/admin-view.js').DriftView} DriftView */
/** @typedef {import('./types/admin-view.js').AgentLogView} AgentLogView */
/** @typedef {import('./types/admin-view.js').ChartDefinition} ChartDefinition */

/** Preserves known view element types instead of widening readonly arrays through Array.isArray.
 * @template T @param {readonly T[]|string|null|undefined} value @returns {value is readonly T[]}
 */
function isArrayView(value) { return Array.isArray(value); }

/** @template {keyof HTMLElementTagNameMap} Tag
 * @param {Element|null} element @param {Tag} tag
 * @returns {element is HTMLElementTagNameMap[Tag]}
 */
function isAdminElement(element, tag) {
  return element?.namespaceURI === "http://www.w3.org/1999/xhtml" && element.localName === tag;
}

/** Reads an optional HTML control without assuming a global DOM constructor or realm.
 * @template {keyof HTMLElementTagNameMap} Tag
 * @param {Tag} tag @param {string} selector @param {ParentNode} [root]
 * @returns {HTMLElementTagNameMap[Tag]|null}
 * @throws If a matching element belongs to another namespace or has the wrong kind.
 */
export function findAdminElement(tag, selector, root = document) {
  const element = root.querySelector(selector);
  if (element === null) return null;
  if (!isAdminElement(element, tag)) throw new Error("Unexpected Admin element kind.");
  return element;
}

/** Reads a required element; absent markup fails before attaching effects to an incorrect control.
 * @template {keyof HTMLElementTagNameMap} Tag
 * @param {Tag} tag @param {string} selector @param {ParentNode} [root]
 * @returns {HTMLElementTagNameMap[Tag]}
 */
export function requireAdminElement(tag, selector, root = document) {
  const element = findAdminElement(tag, selector, root);
  if (element === null) throw new Error("Required Admin element is missing.");
  return element;
}

/** @param {Element|null} element @returns {element is HTMLElement} */
function isAdminHtml(element) {
  return element?.namespaceURI === "http://www.w3.org/1999/xhtml";
}

/** @template {keyof HTMLElementTagNameMap} Tag
 * @param {Tag} tag @param {string} selector @param {ParentNode} [root]
 * @returns {HTMLElementTagNameMap[Tag][]}
 */
function adminElements(tag, selector, root = document) {
  return Array.from(root.querySelectorAll(selector), element => {
    if (!isAdminElement(element, tag)) throw new Error("Unexpected Admin element kind.");
    return element;
  });
}

/** @param {string} selector @param {ParentNode} [root] @returns {HTMLElement[]} */
function adminHtmlElements(selector, root = document) {
  return Array.from(root.querySelectorAll(selector), element => {
    if (!isAdminHtml(element)) throw new Error("Unexpected Admin element kind.");
    return element;
  });
}

/** @param {string} selector @param {ParentNode} [root] */
function adminControls(selector, root = document) {
  return Array.from(root.querySelectorAll(selector), element => {
    if (!isAdminElement(element, "input") && !isAdminElement(element, "select")
        && !isAdminElement(element, "textarea") && !isAdminElement(element, "button")) {
      throw new Error("Unexpected Admin control kind.");
    }
    return element;
  });
}

/** @param {Event} event */
function adminEventElement(event) {
  const ElementConstructor = document.defaultView?.Element;
  return ElementConstructor && event.target instanceof ElementConstructor ? event.target : null;
}

/** @param {Event} event @param {string} selector */
function adminClosest(event, selector) {
  const element = adminEventElement(event)?.closest(selector) ?? null;
  return isAdminHtml(element) ? element : null;
}

/** @type {import('./types/admin-view.js').AdminViewState} */
const state = {
  token: "",
  agents: [],
  policies: [],
  remediations: [],
  selectedAgentId: "",
  selectedPolicyId: "",
  selectedRemediationId: "",
  createdEnrollmentToken: null,
  metricsWindowMs: 5 * 60 * 1000,
  auditCursor: "",
  auditItems: [],
};
let agentDetailOwner = {};
/** @type {readonly JobView[]|null} */ let loadedJobs = null;
let auditJobId = "";
/** @type {object|null} */ let auditRead = null;
const commandTargets = directTargets("command");
const runbookTargets = directTargets("runbook");
let appliedAdminRoute = "";
/** @type {ReturnType<typeof createStorageReader>|null} */ let controllerStorageReader=null;
/** @type {ReturnType<typeof createStorageReader>|null} */ let agentStorageReader=null;
let storagePageSuspended=false;

const ADMIN_ROUTES = new Set([
  "overview",
  "agents",
  "run",
  "runbooks",
  "policies",
  "remediations",
  "audit",
  "settings",
]);

/** @type {Readonly<Record<string,string>>} */
const ADMIN_ROUTE_ALIASES = { approvals: "run", jobs: "run" };

/** @type {Readonly<Record<string,readonly [string,string]>>} */
const ADMIN_ROUTE_PRESENTATION = {
  overview: ["Overview", "Live operational state from the Controller — no inferred health."],
  agents: ["Agents", "Inventory, facts, metrics, and the most recent agent activity."],
  run: ["Run", "Create signed commands, review pending approvals, and inspect assignment state."],
  runbooks: ["Runbooks", "Create signed runbook jobs and review pending approvals."],
  policies: ["Policies & Drift", "Manage policy sources, assignments, and observed drift."],
  remediations: ["Remediations", "Approve policy-driven fixes through their persisted lifecycle."],
  audit: ["Audit", "Review durable product and security events."],
  settings: ["Settings", "Your account, people, enrollment and Controller signing trust."],
};

const DEFAULT_TELEMETRY_WINDOW_MS = 5 * 60 * 1000;
const TELEMETRY_PAGE_LIMIT = 120;
const DETAIL_PAGE_LIMIT = 25;
const JOB_OUTPUT_POLL_ATTEMPTS = 45;
const COMMAND_JOB_EXPIRES_IN_SECONDS = 300;
const TERMINAL_DISPATCH_STATES = new Set(["completed", "partial_success", "failed", "expired", "rejected", "canceled"]);
const TERMINAL_JOB_STATUSES = new Set(["success", "partial_success", "failed", "expired", "canceled"]);

const api = createApiClient({
  tokenProvider: () => state.token,
  formatError: formatApiError,
  onUnauthorized: () => { adminAccounts.expire(); },
});

const adminAccounts = createAdminAccounts({ api, onChange: onAccountState, onOnce: showOnceSecret, onInvalidate: clearOnceSecret });

const directSubmissions = {
  command: createDirectJobSubmission({ createJob: api.createCommandJob, getJob: api.getJob,
    onChange: view => renderDirectSubmission("command", view) }),
  runbook: createDirectJobSubmission({ createJob: api.createRunbookJob, getJob: api.getJob,
    onChange: view => renderDirectSubmission("runbook", view) }),
};

const jobObservation = typeof document !== "undefined" && findAdminElement("pre", "#job-output")
  ? createJobObservationPanel({
      apiClient: api,
      outputReaderFactory: () => createJobOutputReader({ api }),
      elements: {
        status: requireAdminElement("p", "#job-observation-status"),
        lastUpdated: requireAdminElement("p", "#job-last-updated"),
        pause: requireAdminElement("button", "#pause-job-observation"),
        resume: requireAdminElement("button", "#resume-job-observation"),
        audit: findAdminElement("button", "#view-job-audit") ?? undefined,
        output: requireAdminElement("pre", "#job-output"),
        targets: requireAdminElement("div", "#job-targets"),
        artifacts: requireAdminElement("div", "#job-artifacts"),
        command: requireAdminElement("div", "#job-command-details"),
        provenance: requireAdminElement("pre", "#job-catalog-provenance"),
        history: requireAdminElement("button", "#browse-job-output"),
        nextPage: requireAdminElement("button", "#next-job-output-page"),
        outputInfo: requireAdminElement("p", "#job-output-info"),
      },
    })
  : null;

const catalogPanel = typeof document !== "undefined" && findAdminElement("div", "#catalog-list")
  ? createCatalogPanel({ apiClient: api, onJobCreated: async (job, { signal }) => {
      jobObservation?.select(job.job_id);
      const generation = api.getAuthGeneration();
      const [jobs, approvals] = await Promise.all([api.listJobs({ signal }), api.listApprovals("pending", { signal })]);
      signal.throwIfAborted();
      if (api.getAuthGeneration() !== generation || currentAdminRoute() !== "runbooks") return;
      loadedJobs = parseViewArray(jobs,isJobView,"Job");
      renderJobHistory();
      requireAdminElement("div", "#approvals-list").innerHTML = renderApprovals(parseViewArray(approvals,isApprovalView,"Approval"), loadedJobs);
      wireApprovalButtons();
    }, elements: {
      selection: requireAdminElement("p", "#catalog-selection"),
      execution: {
        panel:requireAdminElement("section","#catalog-job-panel"),
        reference:requireAdminElement("pre","#catalog-job-reference"),
        selector:requireAdminElement("input","#catalog-job-selector"),
        preview:requireAdminElement("div","#catalog-job-preview"),
        body:requireAdminElement("pre","#catalog-job-body"),
        confirm:requireAdminElement("input","#catalog-job-confirm"),
        review:requireAdminElement("button","#catalog-job-review"),
        submit:requireAdminElement("button","#catalog-job-submit"),
        check:requireAdminElement("button","#catalog-job-check"),
        retry:requireAdminElement("button","#catalog-job-retry"),
        reset:requireAdminElement("button","#catalog-job-reset"),
        status:requireAdminElement("p","#catalog-job-status"),
      },
      actions: {
        form: requireAdminElement("form", "#catalog-action-form"),
        status: requireAdminElement("p", "#catalog-action-status"), operation: requireAdminElement("p", "#catalog-operation-status"),
        check: requireAdminElement("button", "#check-catalog-sync"), stop: requireAdminElement("button", "#stop-catalog-sync"), resume: requireAdminElement("button", "#resume-catalog-sync"),
        dialog: requireAdminElement("dialog", "#catalog-activation-dialog"), details: requireAdminElement("p", "#catalog-activation-details"),
        confirm: requireAdminElement("button", "#confirm-catalog-activation"), cancel: requireAdminElement("button", "#cancel-catalog-activation"),
        fields: {
          sourceId:requireAdminElement("input","#catalog-source-id"),
          operationId:requireAdminElement("input","#catalog-operation-id"),
          url:requireAdminElement("input","#catalog-url"),
          reference:requireAdminElement("input","#catalog-reference"),
          commit:requireAdminElement("input","#catalog-commit"),
        },
      },
      sources:catalogReadElements("sources"),
      revisions:catalogReadElements("revisions"),
      documents:catalogReadElements("documents"),
    } })
  : null;

if(typeof document!=="undefined") {
  const controllerHost=findAdminElement("div","#controller-storage"),agentHost=findAdminElement("div","#agent-storage");
  if(controllerHost){const panel=createStoragePanel(controllerHost,{scope:"controller",title:"Controller storage"});controllerStorageReader=createStorageReader({scope:"controller",api,onChange:view=>panel.update(view)});}
  if(agentHost){const panel=createStoragePanel(agentHost,{scope:"agent",title:"Agent storage"});agentStorageReader=createStorageReader({scope:"agent",api,onChange:view=>panel.update(view)});}
}

function syncStorageContext() {
  const context=adminViewContext();
  const route=storagePageSuspended||(typeof document!=="undefined"&&document.hidden)?"":context.route;
  const scoped={...context,route,agentId:state.selectedAgentId};
  if(controllerStorageReader?.setContext(scoped))void controllerStorageReader.refresh();
  if(agentStorageReader?.setContext(scoped))void agentStorageReader.refresh();
  if(typeof document!=="undefined"){const host=findAdminElement("div","#agent-storage");if(host)host.hidden=!state.selectedAgentId;}
}

/** @param {import('./types/catalog.js').CatalogLevel} level @returns {import('./types/admin-dom.js').CatalogReadElements} */
function catalogReadElements(level) {
  return {
    list:requireAdminElement("div",level === "sources" ? "#catalog-list" : `#catalog-${level}`),
    status:requireAdminElement("p",`#catalog-${level}-status`),
    first:requireAdminElement("button",`#catalog-${level}-first`),
    next:requireAdminElement("button",`#catalog-${level}-next`),
    retry:requireAdminElement("button",`#catalog-${level}-retry`),
  };
}

function currentAdminRoute() {
  const route = globalThis.location?.hash?.slice(1).toLowerCase() || "overview";
  const canonicalRoute = ADMIN_ROUTE_ALIASES[route] || route;
  return ADMIN_ROUTES.has(canonicalRoute) ? canonicalRoute : "overview";
}

/// Applies a hash route without persisting token or view state in browser storage.
export function applyAdminRoute({ focus = false } = {}) {
  if (typeof document === "undefined") {
    return "overview";
  }
  const route = currentAdminRoute();
  const enteredAudit = route === "audit" && appliedAdminRoute !== route;
  if (appliedAdminRoute === "run" && route !== "run") commandTargets.clearPreview();
  if (appliedAdminRoute === "runbooks" && route !== "runbooks") runbookTargets.clearPreview();
  appliedAdminRoute = route;
  if (route !== "agents") closeAgentRevokeDialog();
  if (route !== "audit" && auditJobId) setAuditJob("");
  adminHtmlElements("[data-route]").forEach((element) => {
    if (typeof element.dataset.route !== "string") throw new Error("Missing Admin route declaration.");
    element.hidden = !element.dataset.route.split(" ").includes(route);
  });
  adminHtmlElements("[data-route-link]").forEach((link) => {
    const active = link.dataset.routeLink === route;
    link.classList.toggle("active", active);
    if (active) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  });
  const [title, subtitle] = ADMIN_ROUTE_PRESENTATION[route];
  const pageTitle = findAdminElement("h1", "#page-title");
  const pageSubtitle = findAdminElement("p", "#page-subtitle");
  if (pageTitle) pageTitle.textContent = title;
  if (pageSubtitle) pageSubtitle.textContent = subtitle;
  if (focus) {
    const target = document.querySelector(`[data-route-focus="${route}"]`);
    if (isAdminHtml(target)) target.focus({ preventScroll: route !== "audit" });
  }
  for (const submission of Object.values(directSubmissions)) submission.setContext(adminViewContext(route));
  jobObservation?.setContext(adminViewContext(route));
  void catalogPanel?.setContext(adminViewContext(route));
  syncStorageContext();
  if (enteredAudit && adminViewContext(route).authenticated) void loadAuditPage().catch(showUiError);
  return route;
}

/**
 * Composes the tested read owner with the shared result panel. Route/auth changes
 * release requests; returning reads the server afresh. View tokens also isolate
 * artifact reads from a later selection, including re-selection of the same ID.
 * Artifact inspection pauses Job observation and has its own bounded read, which
 * is canceled on selection/context change or explicit resume. Missing artifact
 * bodies are reported as unavailable, not as completed Job output.
 * A focused control becoming disabled hands focus to its enabled counterpart;
 * updates never move focus from another reading or input position.
 * @param {{ apiClient: import('./job-observer.js').JobReadApi & { getJobArtifact?: (jobId: string, artifactId: string, options: {signal: AbortSignal}) => Promise<unknown> }, elements: import('./types/admin-dom.js').ObservationElements, clock?: import('./job-observer.js').ObserverClock, outputReaderFactory?:()=>ReturnType<typeof createJobOutputReader> }} options
 */
export function createJobObservationPanel({ apiClient, elements, outputReaderFactory, clock = {
  now: () => Date.now(),
  setTimeout: (callback, delay) => globalThis.setTimeout(callback, delay),
  clearTimeout: (id) => globalThis.clearTimeout(id),
} }) {
  /** @type {ReturnType<typeof createJobObserver> | null} */
  let owner = null;
  /** @type {Readonly<{ jobId: string }> | null} */
  let selection = null;
  let route = "";
  let authenticated = false;
  let authGeneration = 0;
  let disposed = false;
  let renderedJobId = "";
  /** @type {{ controller: AbortController, deadline: import('./types/ui-clock.js').TimerHandle } | null} */
  let artifactRead = null;
  /** @typedef {{selection:Readonly<{jobId:string}>, reader:ReturnType<typeof createJobOutputReader>, page:number, canNext:boolean, snapshot:Readonly<import('./job-observer.js').ObservationSnapshot>|null, failures:number, timer:import('./types/ui-clock.js').TimerHandle|null}} HistoryView */
  /** @type {HistoryView|null} */
  let history = null;
  /** @type {{controller:AbortController,deadline:import('./types/ui-clock.js').TimerHandle,view:HistoryView}|null} */
  let historyRead = null;
  const active = () => !disposed && authenticated && (route === "run" || route === "runbooks");

  function release() {
    cancelArtifactRead();
    cancelHistory();
    const previous = owner;
    owner = null;
    previous?.dispose();
  }

  function cancelHistory() {
    const view = history;
    history = null;
    if (view?.timer !== null && view?.timer !== undefined) clock.clearTimeout(view.timer);
    view?.reader.dispose();
    if (view) { view.timer = null; view.snapshot = null; }
    const previous = historyRead;
    historyRead = null;
    if (previous) { clock.clearTimeout(previous.deadline); previous.controller.abort(); }
  }

  function cancelArtifactRead() {
    const previous = artifactRead;
    artifactRead = null;
    if (previous) {
      clock.clearTimeout(previous.deadline);
      previous.controller.abort();
    }
  }

  /** @param {import('./types/admin-dom.js').PanelText} element @param {string} text */
  function writeText(element, text) {
    if (element.textContent !== text) element.textContent = text;
  }

  /** @param {import('./types/admin-dom.js').PanelHtml} element @param {string} html */
  function writeHtml(element, html) {
    if (element.innerHTML !== html) element.innerHTML = html;
  }

  /** @param {JobView|null} job */
  function renderCommandDetails(job) {
    const program = job?.command_program;
    if (elements.command) {
      elements.command.hidden = !program;
      writeHtml(elements.command, program ? `
        <div>Program <code>${escapeHtml(program)}</code></div>
        <div>Arguments${renderCommandArguments(job?.command_args)}</div>` : "");
    }
    if (elements.provenance) elements.provenance.hidden = Boolean(elements.command && program && !job?.catalog_provenance);
  }

  function renderIdle() {
    renderedJobId = "";
    writeText(elements.status, "Select a job to observe.");
    writeText(elements.lastUpdated, "Last successful update: Not yet.");
    writeText(elements.output, "Run a command or select a job to view output.");
    writeHtml(elements.targets, renderJobTargetTable(null));
    writeHtml(elements.artifacts, renderJobArtifacts(null));
    renderCommandDetails(null);
    if (elements.provenance) writeText(elements.provenance, "Select a Job to inspect its document provenance.");
    elements.pause.disabled = true;
    elements.resume.disabled = true;
    if (elements.audit) elements.audit.hidden = true;
    if (elements.history) { elements.history.disabled = true; elements.history.hidden = !outputReaderFactory; }
    if (elements.nextPage) { elements.nextPage.disabled = true; elements.nextPage.hidden = !outputReaderFactory; }
    if (elements.outputInfo) { elements.outputInfo.hidden = !outputReaderFactory; writeText(elements.outputInfo, "Select a job to read stored output."); }
  }

  /** @param {Readonly<import('./job-observer.js').ObservationError>} error */
  function failureGuidance(error) {
    return error.kind === "authentication" ? "Please authenticate again with an admin token."
      : error.kind === "forbidden" ? "Permission denied. Check your access before retrying."
      : error.kind === "not_found" ? "Job not found. Refresh history or select another job."
      : error.kind === "output_stale" ? "Stored output changed after retention or restore. Reopen stored history to read again."
      : error.kind === "output_limit" ? "An output entry exceeds this read's metadata limit. The entry was not skipped."
      : error.kind === "output_query" ? "The stored output read position is invalid. Reopen the job to read again."
      : error.kind === "output_conflict" || error.kind === "output_gap" ? "Stored output could not be reconciled with the previous read. Reopen stored history before continuing."
      : "The latest job read failed. The last server result is unchanged.";
  }

  /** @param {Readonly<import('./job-observer.js').ObservationSnapshot>} snapshot */
  function render(snapshot) {
    const { phase, job: rawJob, jobId, chunks: rawChunks, output, lastUpdatedAt, error, retryAt } = snapshot;
    const job=rawJob === null ? null : parseViewValue(rawJob,isJobView,"Job");
    const chunks=parseViewArray(rawChunks,isOutputChunkView,"Job output");
    const historyMode = Boolean(history && history.snapshot === snapshot);
    const focusedControl = elements.pause.ownerDocument?.activeElement;
    let description = phase === "loading" ? "Loading job from the Controller."
      : phase === "paused" ? "Observation paused. Pausing observation does not cancel the job."
      : phase === "completed" ? `Observation complete. Server result: ${job?.status || "unknown"}.`
      : "Following job. Pausing observation does not cancel the job.";
    if (historyMode) description = phase === "history_loading" ? "Loading stored history. Live observation is paused."
      : `Browsing stored history, page ${history?.page || 1}. Live observation is paused.`;
    else if (output && phase === "following" && (!output.caughtUp || isTerminalJob(job))) {
      description = `Reading the latest stored output. Server result: ${job?.status || "unknown"}.`;
    }
    if (error) {
      const guidance = failureGuidance(error);
      description = `${guidance} ${retryAt === null ? historyMode ? "Read stopped. Reopen stored history or retry the page." : "Automatic observation stopped. Retry observation to read again." : "Retrying automatically with bounded backoff."}`;
    }
    writeText(elements.status, `${jobId}: ${description}`);
    if (elements.audit) elements.audit.hidden = route !== "run" || job?.id !== jobId || !isTerminalJob(job);
    writeText(elements.lastUpdated, `Last successful update: ${lastUpdatedAt === null ? "Not yet." : new Date(lastUpdatedAt).toISOString()}`);
    elements.pause.disabled = historyMode || !(phase === "loading" || phase === "following" || retryAt !== null);
    elements.resume.disabled = !historyMode && (phase === "loading" || phase === "following");
    elements.resume.textContent = historyMode ? "Resume live observation" : phase === "completed" ? "Refresh result" : phase === "error" ? "Retry observation" : "Resume observation";
    if (elements.history) {
      elements.history.disabled = !outputReaderFactory || !active() || !selection;
      elements.history.textContent = historyMode && error ? "Reopen stored history" : "Browse stored history";
    }
    if (elements.nextPage) {
      elements.nextPage.disabled = !historyMode || retryAt !== null || !history?.canNext || Boolean(error && !error.retryable);
      // Keep a busy next-page control focusable; its owned in-flight guard prevents duplicate reads.
      elements.nextPage.textContent = historyMode && phase === "history_loading" ? "Loading page..."
        : historyMode && error?.retryable && retryAt === null ? "Retry page" : "Next page";
    }
    if (elements.outputInfo && outputReaderFactory) writeText(elements.outputInfo,
      historyMode ? `Stored history · page ${history?.page || 1}. ${output?.caughtUp ? "Read through the current stored snapshot." : "Read the next page to continue."}`
        : output?.trimmed ? "The live view is limited. Some previously displayed output is outside this view; browse stored history to read earlier entries."
        : output && !output.caughtUp ? "More stored output remains. Reading in bounded pages."
        : "Live view of stored output. Browse stored history to read from the beginning.");
    if (focusedControl === elements.pause && elements.pause.disabled && !elements.resume.disabled) {
      elements.resume.focus({ preventScroll: true });
    } else if (focusedControl === elements.resume && elements.resume.disabled && !elements.pause.disabled) {
      elements.pause.focus({ preventScroll: true });
    }
    if (focusedControl === elements.nextPage && elements.nextPage?.disabled && !elements.resume.disabled) elements.resume.focus({ preventScroll: true });
    const text = outputReaderFactory
      ? output ? output.text || "No stored output is present in this snapshot."
        : phase === "loading" || phase === "history_loading" ? "Loading stored output from the Controller."
        : "No stored output snapshot loaded. The last server result is unchanged."
      : job
      ? chunks.length > 0 ? renderJobOutput(chunks, { jobId, job }) : renderJobOutputStatus(job, { jobId, observing: false })
      : `Job: ${jobId}\nNo server result loaded yet.`;
    const sameJob = renderedJobId === jobId;
    const top = sameJob ? elements.output.scrollTop : 0;
    const left = sameJob ? elements.output.scrollLeft : 0;
    writeText(elements.output, text);
    elements.output.scrollTop = top;
    elements.output.scrollLeft = left;
    renderedJobId = jobId;
    writeHtml(elements.targets, renderJobTargetTable(job));
    writeHtml(elements.artifacts, renderJobArtifacts(job));
    renderCommandDetails(job);
    if (elements.provenance) writeText(elements.provenance, formatJobCatalogProvenance(job));
  }

  function ensureOwner() {
    if (owner) return owner;
    const created = createJobObserver({
      api: apiClient, isTerminal: isTerminalJob, clock,
      outputReader: outputReaderFactory?.(),
      onChange: (snapshot) => { if (owner === created && active()) render(snapshot); },
    });
    owner = created;
    return created;
  }

  function pause() {
    if (history) {
      cancelHistory();
      writeText(elements.status, "Stored history is paused. Resume observation to read the current result.");
      if (elements.nextPage) elements.nextPage.disabled = true;
      elements.pause.disabled = true; elements.resume.disabled = false;
    } else owner?.pause();
  }
  function resume() {
    cancelArtifactRead();
    if (active() && selection) {
      if (history || !owner) { cancelHistory(); ensureOwner().select(selection.jobId); }
      else ensureOwner().resume();
    }
  }

  /** @param {HistoryView} view @param {Readonly<import('./job-observer.js').ObservationSnapshot>} snapshot */
  function publishHistory(view, snapshot) {
    if (history !== view || !active() || selection !== view.selection) return false;
    view.snapshot = snapshot;
    try { render(snapshot); }
    catch {
      if (history === view) {
        view.canNext = false; view.reader.dispose();
        view.snapshot = Object.freeze({ ...snapshot, phase: "error", retryAt: null, error: Object.freeze({ kind: "view", status: null, retryable: false }) });
      }
      return false;
    }
    return history === view && active() && selection === view.selection;
  }

  /** One history page owns its Job/detail pair, deadline and finite retry timer. @param {HistoryView} view */
  async function loadHistoryPage(view) {
    if (history !== view || !active() || selection !== view.selection || historyRead) return;
    const prior = view.snapshot;
    const loading = Object.freeze({ phase: "history_loading", jobId: view.selection.jobId, job: prior?.job || null,
      chunks: [], output: prior?.output || null, lastUpdatedAt: prior?.lastUpdatedAt ?? null, retryAt: null, error: null, attempt: view.page });
    if (!publishHistory(view, loading)) return;
    const controller = new AbortController(), { signal } = controller;
    const deadline = clock.setTimeout(() => controller.abort(new DOMException("Stored history read timed out.", "TimeoutError")), 10000);
    const request = { controller, deadline, view };
    historyRead = request;
    let onAbort = () => {};
    /** @type {Promise<never>} */
    const canceled = new Promise((_, reject) => { onAbort = () => reject(signal.reason); signal.addEventListener("abort", onAbort, { once: true }); });
    const current = () => active() && selection === view.selection && history === view && historyRead === request;
    /** @type {import('./types/ui-clock.js').TimerHandle|null} */
    let retryDelay = null;
    try {
      const work = (async () => {
        const job = parseObservedJob(await apiClient.getJob(view.selection.jobId, { signal }), view.selection.jobId);
        signal.throwIfAborted();
        const output = await view.reader.readHistoryPage(view.selection.jobId, { signal });
        signal.throwIfAborted();
        return { job, output };
      })();
      const result = await Promise.race([work, canceled]);
      if (!current()) return;
      view.page += 1; view.failures = 0; view.canNext = result.output.hasMore || !result.output.caughtUp;
      renderedJobId = ""; // Explicit page navigation starts at the new page, unlike live background updates.
      publishHistory(view, Object.freeze({ phase: "history", jobId: view.selection.jobId, job: result.job,
        chunks: result.output.fragments, output: result.output, lastUpdatedAt: clock.now(), retryAt: null, error: null, attempt: view.page }));
    } catch (error) {
      if (!current()) return;
      const failure = classifyJobReadFailure(error, { outputPage: true });
      retryDelay = failure.retryable ? [1000, 2000, 4000][view.failures] ?? null : null;
      view.failures += 1;
      if (!publishHistory(view, Object.freeze({ ...loading, phase: "error", error: failure,
        retryAt: retryDelay === null ? null : clock.now() + retryDelay }))) retryDelay = null;
    } finally {
      clock.clearTimeout(deadline); signal.removeEventListener("abort", onAbort);
      if (historyRead === request) historyRead = null;
    }
    if (retryDelay !== null && history === view && active()) view.timer = clock.setTimeout(() => {
      view.timer = null; void loadHistoryPage(view);
    }, retryDelay);
  }

  async function browseHistory() {
    if (!active() || !selection || !outputReaderFactory) return;
    const selected = selection;
    release();
    const reader = outputReaderFactory(); reader.reset(selected.jobId);
    /** @type {HistoryView} */
    const view = { selection: selected, reader, page: 0, canNext: true, snapshot: null, failures: 0, timer: null };
    history = view;
    await loadHistoryPage(view);
  }

  async function nextHistoryPage() {
    const view = history;
    if (!view || !view.canNext || historyRead || view.timer !== null || (view.snapshot?.error && !view.snapshot.error.retryable)) return;
    view.failures = 0;
    await loadHistoryPage(view);
  }

  const onBrowseHistory = () => { void browseHistory(); };
  const onNextHistoryPage = () => { void nextHistoryPage(); };

  /** @param {string} jobId @param {string} artifactId */
  async function showArtifact(jobId, artifactId) {
    if (!active() || selection?.jobId !== jobId || !apiClient.getJobArtifact) return;
    pause();
    cancelArtifactRead();
    if (elements.outputInfo && outputReaderFactory) writeText(elements.outputInfo, "Artifact inspection. Stored output observation is paused.");
    const currentSelection = selection;
    const controller = new AbortController();
    const { signal } = controller;
    const deadline = clock.setTimeout(() => controller.abort(new DOMException("Artifact read timed out.", "TimeoutError")), 10000);
    const request = { controller, deadline };
    artifactRead = request;
    writeText(elements.output, `Loading artifact ${artifactId}. Job observation is paused.`);
    let onAbort = () => {};
    /** @type {Promise<never>} */
    const canceled = new Promise((_, reject) => {
      onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
    });
    const current = () => active() && selection === currentSelection && artifactRead === request;
    try {
      const artifact = await Promise.race([apiClient.getJobArtifact(jobId, artifactId, { signal }), canceled]);
      if (current()) writeText(elements.output, renderArtifactBody(parseOptionalView(artifact,isArtifactView,"Artifact")));
    } catch {
      if (current()) writeText(elements.output, signal.reason?.name === "TimeoutError"
        ? "Artifact read timed out. Resume job observation or retry the artifact."
        : "Could not load artifact. Check access and retry, or resume job observation.");
    } finally {
      clock.clearTimeout(deadline);
      signal.removeEventListener("abort", onAbort);
      if (artifactRead === request) artifactRead = null;
    }
  }
  elements.pause.addEventListener("click", pause);
  elements.resume.addEventListener("click", resume);
  elements.history?.addEventListener("click", onBrowseHistory);
  elements.nextPage?.addEventListener("click", onNextHistoryPage);
  renderIdle();

  return {
    /** @param {{ route: string, authenticated: boolean, authGeneration?:number }} context */
    setContext(context) {
      if (disposed || (context.route === route && context.authenticated === authenticated && (context.authGeneration ?? 0) === authGeneration)) return;
      const changedIdentity = (context.authGeneration ?? 0) !== authGeneration;
      release();
      authGeneration = context.authGeneration ?? 0;
      route = context.route;
      authenticated = context.authenticated;
      selection = authenticated && !changedIdentity && selection ? Object.freeze({ jobId: selection.jobId }) : null;
      if (!authenticated || !active() || !selection) renderIdle();
      else if (active() && selection) ensureOwner().select(selection.jobId);
    },
    /** @param {string} jobId */
    select(jobId) {
      if (disposed || !authenticated) return;
      const id = String(jobId).trim();
      if (!id) throw new Error("A Job ID is required.");
      cancelArtifactRead();
      cancelHistory();
      selection = Object.freeze({ jobId: id });
      if (active()) ensureOwner().select(id);
    },
    pause,
    resume,
    showArtifact,
    browseHistory,
    nextHistoryPage,
    getSnapshot: () => owner?.getSnapshot() || history?.snapshot || null,
    getJobId: () => selection?.jobId || "",
    captureSelection: () => selection,
    /** @param {unknown} value */
    isCurrentSelection: (value) => active() && value !== null && value === selection,
    dispose() {
      disposed = true;
      selection = null;
      release();
      elements.pause.removeEventListener("click", pause);
      elements.resume.removeEventListener("click", resume);
      elements.history?.removeEventListener("click", onBrowseHistory);
      elements.nextPage?.removeEventListener("click", onNextHistoryPage);
    },
  };
}

/** @param {{agents:unknown,jobs:unknown,approvals:unknown,remediations:unknown}} values */
function renderOverviewSummary({ agents, jobs, approvals, remediations }) {
  const summary = [
    ["Known agents", Array.isArray(agents) ? agents.length : 0],
    ["Recent jobs", Array.isArray(jobs) ? jobs.length : 0],
    ["Pending approvals", Array.isArray(approvals) ? approvals.length : 0],
    ["Remediation requests", Array.isArray(remediations) ? remediations.length : 0],
  ];
  return `<div class="overview-grid">${summary
    .map(
      ([label, value]) => `<div class="overview-card"><small>${escapeHtml(label)}</small><strong>${escapeHtml(value)}</strong></div>`,
    )
    .join("")}</div>`;
}

/** @type {readonly ChartDefinition[]} */
const METRICS_CHARTS = [
  {
    label: "CPU used",
    unit: "%",
    read: (body) => asNumber(body?.cpu?.usage_percent),
  },
  {
    label: "Memory used",
    unit: "%",
    read: (body) => memoryUsedPercent(body),
  },
  {
    label: "Disk used",
    unit: "%",
    read: (body) => diskUsedPercent(body),
  },
  {
    label: "Processes",
    unit: "",
    read: (body) => asNumber(body?.process?.count),
  },
  {
    label: "Failed units",
    unit: "",
    read: (body) => asNumber(body?.service?.failed_units_count),
  },
];

/** @param {unknown} value */
export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/** @param {readonly AgentView[]|null|undefined} agents @param {string} [selectedAgentId] */
export function renderAgents(agents, selectedAgentId = "") {
  if (!isArrayView(agents) || agents.length === 0) {
    return '<div class="empty">No agents enrolled.</div>';
  }
  return agents
    .map((agent) => {
      const labels = isArrayView(agent.labels)
        ? agent.labels.map((label) => `${label.key}=${label.value}`).join(", ")
        : "";
      const platform = [agent.os, agent.arch].filter(Boolean).join("/");
      const age =
        typeof agent.last_seen_age_seconds === "number"
          ? `last seen ${agent.last_seen_age_seconds}s ago`
          : "";
      const session = agent.connected ? "session connected" : "session disconnected";
      const meta = [agent.hostname, platform, session, age].filter(Boolean).join(" · ");
      const selectedClass = agent.id === selectedAgentId ? " selected" : "";
      const status = agentDisplayStatus(agent);
      const revokedBadge = agent.revoked
        ? '<span class="status-pill revoked">revoked</span>'
        : "";
      return `
        <button class="agent-row${selectedClass}" type="button" data-agent-id="${escapeHtml(agent.id)}">
          <span>
            <strong>${escapeHtml(agent.name || agent.id)}</strong>
            <small>${escapeHtml(agent.id)}</small>
          </span>
          <span class="agent-status">
            <span class="status-pill ${escapeHtml(status)}">${escapeHtml(status)}</span>
            ${revokedBadge}
          </span>
          <small class="labels">${escapeHtml(labels || "no labels")}</small>
          <small class="agent-meta">${escapeHtml(meta || "no facts summary")}</small>
        </button>
      `;
    })
    .join("");
}

/** @param {Partial<AgentView>|null|undefined} agent */
export function agentDisplayStatus(agent) {
  if (agent?.revoked) {
    return "offline";
  }
  if (agent?.connected) {
    return "online";
  }
  if (agent?.status === "reconnecting") {
    return "stale";
  }
  return agent?.status || "unknown";
}

/** @param {Partial<AgentView>|null|undefined} agent
 * @param {boolean} [canPrepareCommand]
 * @param {boolean} [canRevokeKey]
 * @param {boolean} [revocationPending]
 */
export function renderAgentDetail(agent, canPrepareCommand = false, canRevokeKey = false, revocationPending = false) {
  if (!agent) {
    return '<div class="empty">Select an agent.</div>';
  }
  const status = agentDisplayStatus(agent);
  const policies = isArrayView(agent.assigned_policy_ids)
    ? agent.assigned_policy_ids.join(", ")
    : "";
  const capabilities = isArrayView(agent.capabilities)
    ? agent.capabilities.join(", ")
    : "";
  const rows = [
    ["Status", status],
    ["Session", agent.connected ? "connected" : "disconnected"],
    ["Revoked", agent.revoked ? "yes" : "no"],
    ["Hostname", agent.hostname],
    ["Platform", [agent.os, agent.arch].filter(Boolean).join("/")],
    ["Last seen", typeof agent.last_seen_age_seconds === "number" ? `${agent.last_seen_age_seconds}s ago` : ""],
    ["Assigned policies", policies],
    ["Capabilities", capabilities],
    ["Capability reported", formatUnixMillis(agent.capability_reported_at_ms)],
  ];
  return `
    <div class="agent-detail-heading">
      <div class="agent-detail-identity">
        <strong>${escapeHtml(agent.name || agent.id)}</strong>
        <small>${escapeHtml(agent.id)}</small>
        ${canPrepareCommand && agent.revoked
          ? '<small>Key revoked. This Agent cannot receive new commands.</small>'
          : ""}
      </div>
      <div class="agent-detail-actions">
        ${canPrepareCommand && agent.id
          ? `<button type="button" class="account-secondary" data-prepare-command-agent="${escapeHtml(agent.id)}"${agent.revoked ? " disabled" : ""}>Prepare command</button>`
          : ""}
        ${canRevokeKey && agent.id
          ? `<button type="button" class="agent-revoke-button" data-revoke-agent="${escapeHtml(agent.id)}"${agent.revoked || revocationPending ? " disabled" : ""}>Revoke Agent key</button>`
          : ""}
      </div>
    </div>
    <div class="detail-grid">
      ${rows
        .map(
          ([label, value]) => `
            <div>
              <small>${escapeHtml(label)}</small>
              <strong>${escapeHtml(formatOptional(value))}</strong>
            </div>
          `,
        )
        .join("")}
    </div>
  `;
}

/** @param {import('./types/admin-view.js').SnapshotView<unknown>|null|undefined} snapshot @param {string} missingText */
export function renderSnapshot(snapshot, missingText) {
  if (!snapshot || !snapshot.body) {
    return missingText;
  }
  const agentTime = formatUnixMillis(snapshot.agent_system_time_ms);
  const collectedAt = formatUnixMillis(snapshot.collected_at_ms);
  const header = [
    agentTime ? `Agent time: ${agentTime}` : "",
    collectedAt ? `Stored at: ${collectedAt}` : "",
  ].filter(Boolean);
  const body = JSON.stringify(snapshot.body, null, 2);
  return header.length > 0 ? `${header.join("\n")}\n\n${body}` : body;
}

/** @param {SnapshotView|null|undefined} snapshot @param {string} [missingText] */
export function renderFactsInventory(snapshot, missingText = "No facts snapshot.") {
  if (!snapshot || !snapshot.body) {
    return `<div class="empty">${escapeHtml(missingText)}</div>`;
  }
  const body = snapshot.body;
  const rows = [
    ["OS", [body.os, body.arch].filter(Boolean).join("/")],
    ["Hostname", body.hostname],
    ["CPU logical cores", body?.cpu?.logical_count],
    ["Memory total", formatKilobytes(body?.memory?.total_kb)],
    [
      "Memory modules",
      body?.memory?.module_count_known === false
        ? "unknown"
        : formatOptional(body?.memory?.module_count),
    ],
    ["Disk devices", formatOptional(body?.disk?.device_count)],
    ["Mounts", formatOptional(body?.disk?.mount_count)],
    ["Root disk total", formatKilobytes(body?.disk?.root_total_kb)],
    ["Root filesystem", body?.disk?.root_filesystem],
    ["Root FS type", body?.disk?.root_fs_type],
    [
      "Network interfaces",
      isArrayView(body?.network?.interfaces)
        ? String(body.network.interfaces.length)
        : "unknown",
    ],
  ];
  return `
    <div class="inventory-grid">
      ${rows
        .map(
          ([label, value]) => `
            <div class="inventory-card">
              <small>${escapeHtml(label)}</small>
              <strong>${escapeHtml(formatOptional(value))}</strong>
            </div>
          `,
        )
        .join("")}
    </div>
  `;
}

/** @param {SnapshotView|null|undefined} snapshot @param {string} [missingText] */
export function renderDiskInventory(snapshot, missingText = "No disk inventory.") {
  if (!snapshot || !snapshot.body) {
    return `<div class="empty">${escapeHtml(missingText)}</div>`;
  }
  const disk = snapshot.body.disk || {};
  const devices = isArrayView(disk.devices) ? disk.devices : [];
  const mounts = isArrayView(disk.mounts) ? disk.mounts : [];
  /** @type {{name?:string,kind?:string,size:string,mount?:string,fs?:string}[]} */
  const deviceRows = devices.flatMap((device) => {
    const base = [
      {
        name: device.name,
        kind: device.kind,
        size: formatKilobytes(device.size_kb),
        mount: "device",
        fs: "",
      },
    ];
    const partitions = isArrayView(device.partitions)
      ? device.partitions.map((partition) => ({
          name: partition.name,
          kind: "partition",
          size: formatKilobytes(partition.size_kb),
          mount: "",
          fs: "",
        }))
      : [];
    return base.concat(partitions);
  });
  const mountRows = mounts.map((mount) => ({
    name: mount.source,
    kind: "mount",
    size: "",
    mount: mount.mount_point,
    fs: mount.fs_type,
  }));
  const rows = deviceRows.concat(mountRows);
  if (rows.length === 0) {
    return `<div class="empty">${escapeHtml(missingText)}</div>`;
  }
  return `
    <table class="data-table">
      <thead>
        <tr>
          <th>Source</th>
          <th>Kind</th>
          <th>Size</th>
          <th>Mount</th>
          <th>FS</th>
        </tr>
      </thead>
      <tbody>
        ${rows
          .map(
            (row) => `
              <tr>
                <td>${escapeHtml(formatOptional(row.name))}</td>
                <td>${escapeHtml(formatOptional(row.kind))}</td>
                <td>${escapeHtml(row.size || "")}</td>
                <td>${escapeHtml(row.mount || "")}</td>
                <td>${escapeHtml(row.fs || "")}</td>
              </tr>
            `,
          )
          .join("")}
      </tbody>
    </table>
  `;
}

/** @param {DriftView|null|undefined} report */
export function renderDrift(report) {
  if (!report) {
    return '<div class="empty">No drift report.</div>';
  }
  const agentTime = formatUnixMillis(report.agent_system_time_ms);
  const checkedAt = formatUnixMillis(report.checked_at_ms);
  const timeMeta = [agentTime ? `Agent time ${agentTime}` : "", checkedAt ? `Checked ${checkedAt}` : ""]
    .filter(Boolean)
    .join(" | ");
  const remediation = report.status === "compliant" ? "" : [
    report.acknowledged ? `acknowledged by ${report.acknowledged_by || "operator"}` : "open",
    report.resolved ? `resolved by ${report.resolution_job_id || "remediation job"}` : "not resolved",
  ].join(" · ");
  return `
    <div class="drift-summary">
      <span class="status-pill ${escapeHtml(report.status)}">${escapeHtml(report.status)}</span>
      <strong>${escapeHtml(report.policy_name)}</strong>
    </div>
    ${report.report_id ? `<div class="snapshot-time">${escapeHtml(`Report #${report.report_id}`)}</div>` : ""}
    ${timeMeta ? `<div class="snapshot-time">${escapeHtml(timeMeta)}</div>` : ""}
    ${remediation ? `<div class="snapshot-time">${escapeHtml(remediation)}</div>` : ""}
    <div class="diff-grid">
      <section>
        <h3>Expected</h3>
        <pre>${escapeHtml(report.expected)}</pre>
      </section>
      <section>
        <h3>Actual</h3>
        <pre>${escapeHtml(report.actual)}</pre>
      </section>
    </div>
  `;
}

/** @param {import('./types/admin-view.js').MetadataPage<DriftView>|null|undefined} page */
export function renderDriftHistory(page) {
      const reports = snapshotItems(page);
  if (reports.length === 0) {
    return '<div class="empty">No drift history.</div>';
  }
  return reports
    .map(
      (report) => `
        <div class="compact-row">
          <span class="status-pill ${escapeHtml(report.status || "unknown")}">${escapeHtml(report.status || "unknown")}</span>
          <span>
            <strong>${escapeHtml(report.policy_name || "policy")}</strong>
            ${report.report_id ? `<small>${escapeHtml(`Report #${report.report_id}`)}</small>` : ""}
            <small>${escapeHtml(formatUnixMillis(report.agent_system_time_ms || report.checked_at_ms) || "unknown time")}</small>
            ${report.status === "compliant" ? "" : `<small>${escapeHtml(report.resolved ? `resolved by ${report.resolution_job_id || "remediation job"}` : "open")}</small>`}
          </span>
        </div>
      `,
    )
    .join("");
}

/** @param {unknown} value */
export function formatUnixMillis(value) {
  if (typeof value!=="number" || !Number.isFinite(value)) {
    return "";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return `${date.toISOString()} (${value} ms)`;
}

/** @param {unknown} value */
export function asNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

/** @param {unknown} part @param {unknown} total */
export function percent(part, total) {
  const partNumber = asNumber(part);
  const totalNumber = asNumber(total);
  if (partNumber === null || totalNumber === null || totalNumber <= 0) {
    return null;
  }
  return (partNumber / totalNumber) * 100;
}

/** @param {TelemetryBody|null|undefined} body */
export function diskUsedPercent(body) {
  const direct = asNumber(body?.disk?.used_percent);
  if (direct !== null) {
    return direct;
  }
  const used = asNumber(body?.disk?.used_kb);
  const total = asNumber(body?.disk?.total_kb);
  if (used === null || total === null || total <= 0) {
    return null;
  }
  return (used / total) * 100;
}

/** @param {TelemetryBody|null|undefined} body */
export function memoryUsedPercent(body) {
  const direct = asNumber(body?.memory?.used_percent);
  if (direct !== null) {
    return direct;
  }
  return percent(body?.memory?.used_kb, body?.memory?.total_kb);
}

/** @param {unknown} value */
export function formatKilobytes(value) {
  const kilobytes = asNumber(value);
  if (kilobytes === null) {
    return "unknown";
  }
  if (kilobytes >= 1024 * 1024) {
    return `${(kilobytes / 1024 / 1024).toFixed(1)} GiB`;
  }
  if (kilobytes >= 1024) {
    return `${(kilobytes / 1024).toFixed(1)} MiB`;
  }
  return `${kilobytes} KiB`;
}

/** @param {unknown} value */
function formatOptional(value) {
  return value === null || value === undefined || value === "" ? "unknown" : String(value);
}

/** @param {SnapshotView|null|undefined} snapshot */
export function snapshotTimeMs(snapshot) {
  return (
    asNumber(snapshot?.agent_system_time_ms) ??
    asNumber(snapshot?.collected_at_ms) ??
    asNumber(snapshot?.checked_at_ms) ??
    asNumber(snapshot?.body?.system_time_ms)
  );
}

/** @template {SnapshotView} T @param {readonly T[]|null|undefined} snapshots @param {number} [windowMs] @returns {T[]} */
export function recentSnapshots(snapshots, windowMs = DEFAULT_TELEMETRY_WINDOW_MS) {
  const rows = (isArrayView(snapshots) ? snapshots : [])
    .map((snapshot) => ({ snapshot, time: snapshotTimeMs(snapshot) }))
    .filter(/** @param {{snapshot:T,time:number|null}} row @returns {row is {snapshot:T,time:number}} */ (row) => row.time !== null)
    .sort((left, right) => left.time - right.time);
  if (rows.length === 0) {
    return [];
  }
  const newest = rows[rows.length - 1].time;
  const cutoff = newest - windowMs;
  return rows.filter((row) => row.time >= cutoff).map((row) => row.snapshot);
}

/** @param {readonly SnapshotView[]} snapshots @param {readonly ChartDefinition[]} definitions @param {string} [emptyText] @param {number} [windowMs] */
export function renderTelemetryCharts(
  snapshots,
  definitions,
  emptyText = "No recent telemetry snapshots.",
  windowMs = DEFAULT_TELEMETRY_WINDOW_MS,
) {
  const recent = recentSnapshots(snapshots, windowMs);
  if (recent.length === 0) {
    return `<div class="empty">${escapeHtml(emptyText)}</div>`;
  }
  const first = snapshotTimeMs(recent[0]);
  const last = snapshotTimeMs(recent[recent.length - 1]);
  const range = [formatClock(first), formatClock(last)].filter(Boolean).join(" - ");
  const cards = definitions
    .map((definition) => renderChartCard(recent, definition))
    .join("");
  return `
    <div class="chart-window">
      <strong>Last ${escapeHtml(formatDuration(windowMs))}</strong>
      <small>${escapeHtml(range || `${recent.length} sample(s)`)}</small>
    </div>
    <div class="chart-grid">${cards}</div>
  `;
}

/** @param {unknown} value */
function formatDuration(value) {
  const milliseconds = asNumber(value);
  if (milliseconds === null || milliseconds <= 0) {
    return "5 minutes";
  }
  const minutes = Math.round(milliseconds / 60_000);
  return minutes === 1 ? "1 minute" : `${minutes} minutes`;
}

/** @param {readonly SnapshotView[]} snapshots @param {ChartDefinition} definition */
function renderChartCard(snapshots, definition) {
  const series = snapshots
    .map((snapshot) => ({
      time: snapshotTimeMs(snapshot),
      value: definition.read(snapshot.body || {}),
    }))
    .filter(/** @param {{time:number|null,value:number|null}} point @returns {point is import('./types/admin-view.js').MetricPoint} */ (point) => point.time !== null && point.value !== null);
  const latest = series.length > 0 ? series[series.length - 1].value : null;
  const latestLabel = latest === null ? "No samples" : formatMetricValue(latest, definition.unit);
  return `
    <article class="chart-card">
      <div class="chart-card-heading">
        <span>${escapeHtml(definition.label)}</span>
        <strong>${escapeHtml(latestLabel)}</strong>
      </div>
      ${renderSparkline(series)}
    </article>
  `;
}

/** @param {readonly import('./types/admin-view.js').MetricPoint[]} series */
function renderSparkline(series) {
  if (series.length === 0) {
    return '<div class="chart-empty">No samples</div>';
  }
  const width = 300;
  const height = 96;
  const padX = 10;
  const padY = 14;
  const values = series.map((point) => point.value);
  let min = Math.min(...values);
  let max = Math.max(...values);
  if (min === max) {
    min -= 1;
    max += 1;
  }
  const points = series
    .map((point, index) => {
      const x =
        series.length === 1 ? width / 2 : padX + (index * (width - padX * 2)) / (series.length - 1);
      const ratio = (point.value - min) / (max - min);
      const y = height - padY - ratio * (height - padY * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
  return `
    <svg class="sparkline" viewBox="0 0 ${width} ${height}" role="img" aria-label="Telemetry trend">
      <line class="sparkline-axis" x1="${padX}" y1="${height - padY}" x2="${width - padX}" y2="${height - padY}"></line>
      <polyline class="sparkline-line" points="${points}"></polyline>
    </svg>
  `;
}

/** @param {number} value @param {string} unit */
function formatMetricValue(value, unit) {
  if (unit === "%") {
    return `${value.toFixed(1)}%`;
  }
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

/** @param {unknown} value */
function formatClock(value) {
  const number = asNumber(value);
  if (number === null) {
    return "";
  }
  const date = new Date(number);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  return date.toISOString().slice(11, 19);
}

/** @param {readonly AuditView[]|null|undefined} events @param {string} [jobId] */
export function renderAudit(events, jobId = "") {
  if (!isArrayView(events) || events.length === 0) {
    return '<div class="empty">No audit events.</div>';
  }
  const ordered = jobId ? [...events].sort((a, b) => auditActorOrder(a) - auditActorOrder(b)) : events;
  return ordered.map(event => {
    const actorLabel = jobId && event.action === "job_created" ? "Requester: "
      : jobId && event.action === "approval_approved" ? "Approver: " : "";
    const hasJobResult = (event.category === "job" && event.action === "job_created")
      || (event.category === "approval" && event.action === "approval_approved");
    const target = escapeHtml(event.target);
    const resultButton = hasJobResult && event.target?.trim()
      ? `<button type="button" class="account-secondary" data-audit-job-id="${target}" aria-label="View job result for ${target}">View job result</button>`
      : "";
    return `
        <div class="audit-row">
          <span class="status-pill ${escapeHtml(event.category)}">${escapeHtml(event.category)}</span>
          <strong>${escapeHtml(event.action)}</strong>
          <div class="audit-row-target">
            <small>${actorLabel}${escapeHtml(event.actor)} → ${target}</small>
            ${resultButton}
          </div>
          <code>${escapeHtml(event.value_kind)}:${escapeHtml(event.value)}</code>
        </div>
    `;
  }).join("");
}

/** @param {AuditView} event */
function auditActorOrder(event) {
  if (event.action === "job_created") return 0;
  if (event.action === "approval_approved") return 1;
  return 2;
}

function renderJobHistory() {
  if (loadedJobs === null) return;
  const filter = requireAdminElement("input", "#job-id-filter").value;
  const matches = filter ? loadedJobs.filter(job => job.id?.includes(filter)) : loadedJobs;
  const noMatch = Boolean(filter) && matches.length === 0;
  requireAdminElement("div", "#jobs-list").innerHTML = noMatch ? "" : renderJobs(matches);
  requireAdminElement("p", "#job-filter-status").textContent = noMatch
    ? "No matching Job IDs in the loaded history."
    : "";
}

/** @param {readonly JobView[]|null|undefined} jobs */
export function renderJobs(jobs) {
  if (!isArrayView(jobs) || jobs.length === 0) {
    return '<div class="empty">No jobs created.</div>';
  }
  return jobs
    .map((job) => {
      const command = [job.command_program, ...(job.command_args || [])].filter(Boolean).join(" ");
      const dispatchState = job.dispatch_state || job.status || "unknown";
      const targets = isArrayView(job.target_agents) ? job.target_agents : [];
      const connectedCount = targets.filter((target) => target?.connected).length;
      const targetSummary =
        targets.length > 0
          ? `${targets.length} target(s), ${connectedCount} connected`
          : `${job.target_count ?? 0} target(s)`;
      const assignmentSummarySource =
        job.assignment_summary && typeof job.assignment_summary === "object" ? job.assignment_summary : null;
      const assignmentEntries = assignmentSummarySource
        ? ["queued", "dispatched", "accepted", "started", "succeeded", "failed", "rejected", "canceled", "expired", "skipped"]
            .map(/** @returns {[string,number]} */ (status) => [status, Number(assignmentSummarySource[status] || 0)])
            .filter(([, count]) => count > 0)
        : Array.from(
            targets.reduce((counts, target) => {
              const status = target?.assignment_status;
              if (status) {
                counts.set(status, (counts.get(status) || 0) + 1);
              }
              return counts;
            }, /** @type {Map<string,number>} */ (new Map())),
          );
      const assignmentSummary =
        assignmentEntries.length > 0
          ? `, ${assignmentEntries.map(([status, count]) => `${count} ${status}`).join(", ")}`
          : "";
      return `
        <button class="job-row" type="button" data-job-id="${escapeHtml(job.id)}">
          <span>
            <strong>${escapeHtml(job.id)}</strong>
            <small>${escapeHtml(command || "non-command job")}</small>
          </span>
          <span class="job-status">
            <span class="status-pill ${escapeHtml(job.status || "unknown")}">${escapeHtml(job.status || "unknown")}</span>
            <span class="status-pill ${escapeHtml(dispatchState)}">${escapeHtml(dispatchState)}</span>
          </span>
          <small>${escapeHtml(`${targetSummary}${assignmentSummary}`)}</small>
        </button>
      `;
    })
    .join("");
}

/** Formats only verified provenance fields for a textContent result view. */
/** @param {JobView|null|undefined} job */
export function formatJobCatalogProvenance(job) {
  if (!job || !("catalog_provenance" in job)) return "Catalog provenance was not reported by this Controller.";
  const value = job.catalog_provenance;
  if (value === null) return "No catalog provenance. This Job was created through another input path.";
  if (!value || typeof value !== "object" || typeof value.source_id !== "string" || !value.source_id
      || typeof value.path !== "string" || !value.path || typeof value.commit !== "string"
      || !/^[a-f0-9]{40}([a-f0-9]{24})?$/.test(value.commit) || typeof value.checksum !== "string" || !/^[a-f0-9]{64}$/.test(value.checksum)) return "Catalog provenance could not be verified.";
  return `Catalog source: ${value.source_id}\nCommit: ${value.commit}\nDocument: ${value.path}\nSHA256: ${value.checksum}`;
}

const UNKNOWN_EXECUTION_OUTCOME = "Execution outcome unknown.";

/** @param {string|null|undefined} reason */
function isUnknownExecutionOutcome(reason) {
  return reason === "execution_outcome_unknown" || reason === "exit_code=-1,reason=execution_outcome_unknown";
}

/** @param {TargetView} target */
function renderAssignmentError(target) {
  const reason = escapeHtml(target.last_error || "");
  if (target.assignment_status !== "failed" || !isUnknownExecutionOutcome(target.last_error)) return reason;
  return `${reason}<div><strong>${UNKNOWN_EXECUTION_OUTCOME}</strong> Check for changes on the server before rerunning.</div>`;
}

/** @param {JobView|null|undefined} job */
export function renderJobTargetTable(job) {
  const targets = isArrayView(job?.target_agents) ? job.target_agents : [];
  if (targets.length === 0) {
    return '<div class="empty">No target assignment details.</div>';
  }
  return `
    <table class="data-table">
      <thead>
        <tr>
          <th>Agent</th>
          <th>Agent state</th>
          <th>Session</th>
          <th>Assignment</th>
          <th>Task</th>
          <th>Last error</th>
        </tr>
      </thead>
      <tbody>
        ${targets
          .map(
            (target) => `
              <tr>
                <td>${escapeHtml(target.agent_id || "agent")}</td>
                <td>${escapeHtml(target.revoked ? "revoked" : target.status || "unknown")}</td>
                <td>${escapeHtml(target.connected ? "connected" : "disconnected")}</td>
                <td>${escapeHtml(target.assignment_status || "not assigned")}</td>
                <td>${escapeHtml(target.task_id || "")}</td>
                <td>${renderAssignmentError(target)}</td>
              </tr>
            `,
          )
          .join("")}
      </tbody>
    </table>
  `;
}

/** @param {JobView|null|undefined} job */
export function renderJobArtifacts(job) {
  const artifacts = isArrayView(job?.rendered_artifacts) ? job.rendered_artifacts : [];
  if (artifacts.length === 0) {
    return '<div class="empty">No rendered artifacts.</div>';
  }
  return `
    <table class="data-table">
      <thead>
        <tr>
          <th>Artifact</th>
          <th>Class</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>
        ${artifacts
          .map((artifact) => {
            const checksum = String(artifact?.checksum_sha256 || "");
            return `
              <tr class="artifact-row">
                <td>
                  <strong>${escapeHtml(artifact?.artifact_id || "artifact")}</strong>
                  <small>${escapeHtml(`agent=${artifact?.agent_id || ""} task=${artifact?.task_id || ""}`)}</small>
                  <small>${escapeHtml(`sha256=${checksum.slice(0, 12)} size=${artifact?.size_bytes ?? 0}`)}</small>
                </td>
                <td>${escapeHtml(artifact?.retention_class || "artifact")}</td>
                <td>
                  <button type="button" data-artifact-id="${escapeHtml(artifact?.artifact_id || "")}" data-artifact-job-id="${escapeHtml(job?.id || "")}">Open</button>
                </td>
              </tr>
            `;
          })
          .join("")}
      </tbody>
    </table>
  `;
}

/** @param {ArtifactView|null|undefined} artifact */
export function renderArtifactBody(artifact) {
  if (!artifact) {
    return "Artifact body is missing or no longer available.";
  }
  const bytes = isArrayView(artifact.content_bytes)
    ? artifact.content_bytes.map((value) => Number(value)).filter((value) => Number.isInteger(value) && value >= 0 && value <= 255)
    : [];
  const checksum = String(artifact.checksum_sha256 || "");
  const text = printableArtifactPreview(bytes);
  const lines = [
    `Artifact: ${artifact.artifact_id || ""}`,
    `Job: ${artifact.job_id || ""}`,
    `Agent: ${artifact.agent_id || ""}`,
    `Task: ${artifact.task_id || ""}`,
    `Class: ${artifact.retention_class || ""}`,
    `Size: ${artifact.size_bytes ?? bytes.length} bytes`,
    `SHA-256: ${checksum.slice(0, 12)}`,
    "",
    text ? `Preview:\n${text}` : "Preview unavailable for non-printable content.",
  ];
  return lines.join("\n");
}

/** @param {readonly number[]} bytes */
function printableArtifactPreview(bytes) {
  if (bytes.length === 0) {
    return "";
  }
  const visible = bytes.every((value) => value === 9 || value === 10 || value === 13 || (value >= 32 && value <= 126));
  if (!visible) {
    return "";
  }
  return String.fromCharCode(...bytes).slice(0, 4096);
}

/** @param {readonly string[]|undefined} args */
function renderCommandArguments(args) {
  if (!args?.length) return `<small>${args ? "No arguments" : "Arguments unavailable"}</small>`;
  return `<ol>${args.map((arg) => `<li><code>${escapeHtml(JSON.stringify(arg))}</code></li>`).join("")}</ol>`;
}

/** @param {readonly ApprovalView[]|null|undefined} approvals @param {readonly JobView[]} [jobs] */
export function renderApprovals(approvals, jobs = []) {
  if (!isArrayView(approvals) || approvals.length === 0) {
    return '<div class="empty">No pending approvals.</div>';
  }
  return approvals
    .map((approval) => {
      const expires = formatUnixMillis(approval.expires_at_ms) || "unknown expiry";
      const job = approval.job_id && isArrayView(jobs)
        ? jobs.find((item) => item.id === approval.job_id)
        : undefined;
      const targets = isArrayView(job?.target_agents) ? job.target_agents : [];
      const targetIds = job?.target_agent_ids ?? targets.map((target) => target.agent_id);
      const agentId = targetIds.length === 1 ? targetIds[0] : undefined;
      let details = "<small>Job details unavailable.</small>";
      if (job?.command_program && agentId) {
        details = `
          <div class="approval-command">
            <div>Target Agent <code>${escapeHtml(agentId)}</code></div>
            <div>Program <code>${escapeHtml(job.command_program)}</code></div>
            <div>Arguments${renderCommandArguments(job.command_args)}</div>
          </div>`;
      } else if (job) {
        const targetText = targets.length
          ? targets.map((target) => `${target.agent_id || "agent"}:${target.assignment_status || "pending"}`).join(", ")
          : `${job.target_count ?? 0} target(s)`;
        details = `<small>${escapeHtml(targetText)}</small>`;
      }
      const jobLabel = escapeHtml(approval.job_id || approval.id);
      return `
        <div class="approval-row">
          <span class="status-pill ${escapeHtml(approval.status || "pending")}">${escapeHtml(approval.status || "pending")}</span>
          <div class="approval-details">
            <strong>${jobLabel}</strong>
            <small>${escapeHtml(approval.reason || "approval required")}</small>
            ${details}
            <small>expires ${escapeHtml(expires)}</small>
          </div>
          <button type="button" aria-label="Approve ${jobLabel}" data-approve-approval-id="${escapeHtml(approval.id)}">Approve</button>
          <button type="button" aria-label="Reject ${jobLabel}" data-reject-approval-id="${escapeHtml(approval.id)}">Reject</button>
        </div>
      `;
    })
    .join("");
}

/** @param {readonly RemediationView[]|null|undefined} remediations @param {string} [selectedRemediationId] */
export function renderRemediations(remediations, selectedRemediationId = "") {
  if (!isArrayView(remediations) || remediations.length === 0) {
    return '<div class="empty">No remediation requests.</div>';
  }
  return remediations
    .map((remediation) => {
      const selectedClass = remediation.id === selectedRemediationId ? " selected" : "";
      const updated = formatUnixMillis(remediation.updated_at_ms) || "unknown time";
      const job = remediation.job_id ? `job ${remediation.job_id}` : "no job";
      const origin = remediation.origin_drift_report_id ? `drift report #${remediation.origin_drift_report_id}` : "origin report unavailable";
      const verificationJob = remediation.verification_job_id ? `verification job ${remediation.verification_job_id}` : "no verification job";
      const verification = remediation.verification_assignment_status
        ? `verification ${remediation.verification_assignment_status}`
        : remediation.verification_job_id ? "verification status unavailable" : "verification not scheduled";
      const evidence = remediation.verification_evidence_status
        ? `evidence ${remediation.verification_evidence_status}`
        : "no verification evidence";
      const legacy = remediation.legacy_state || remediation.lifecycle_source !== "persisted"
        ? remediation.legacy_state || "legacy read model"
        : "persisted lifecycle";
      return `
        <button class="compact-row${selectedClass}" type="button" data-remediation-id="${escapeHtml(remediation.id)}">
          <span class="status-pill ${escapeHtml(remediation.status || "unknown")}">${escapeHtml(remediation.status || "unknown")}</span>
          <span>
            <strong>${escapeHtml(remediation.policy_id || remediation.policy_name || "policy")}</strong>
            <small>${escapeHtml(remediation.agent_id || "agent")} · ${escapeHtml(job)} · ${escapeHtml(updated)}</small>
            <small>${escapeHtml(remediation.runbook_ref || "no runbook ref")}</small>
            <small>${escapeHtml(remediation.risk_summary || "approval required")}</small>
            <small>${escapeHtml(origin)} · ${escapeHtml(verificationJob)}</small>
            <small>${escapeHtml(verification)} · ${escapeHtml(evidence)} · ${escapeHtml(legacy)}</small>
          </span>
        </button>
      `;
    })
    .join("");
}

/** @param {readonly PolicyView[]|null|undefined} policies @param {string} [selectedPolicyId] */
export function renderPolicies(policies, selectedPolicyId = "") {
  if (!isArrayView(policies) || policies.length === 0) {
    return '<div class="empty">No policies saved.</div>';
  }
  return policies
    .map((policy) => {
      const selectedClass = policy.id === selectedPolicyId ? " selected" : "";
      return `
        <button class="policy-row${selectedClass}" type="button" data-policy-id="${escapeHtml(policy.id)}">
          <span>
            <strong>${escapeHtml(policy.name || policy.id)}</strong>
            <small>${escapeHtml(policy.id)}</small>
          </span>
          <span class="status-pill active">v${escapeHtml(policy.version || 1)}</span>
        </button>
      `;
    })
    .join("");
}

/** @param {readonly PolicyAssignmentView[]|null|undefined} assignments @param {string} [selectedAgentId] */
export function renderAgentPolicies(assignments, selectedAgentId = "") {
  if (!selectedAgentId) {
    return '<div class="empty">Select an agent to view assigned policies.</div>';
  }
  if (!isArrayView(assignments) || assignments.length === 0) {
    return '<div class="empty">No policies assigned to this agent.</div>';
  }
  return assignments
    .map(
      (assignment) => `
        <div class="compact-row">
          <span class="status-pill active">assigned</span>
          <span>
            <strong>${escapeHtml(assignment.policy_id || "policy")}</strong>
            <small>${escapeHtml(formatUnixMillis(assignment.assigned_at_ms) || selectedAgentId)}</small>
          </span>
        </div>
      `,
    )
    .join("");
}

/** @param {import('./types/admin-view.js').MetadataPage<AgentLogView>|null|undefined} page */
export function renderAgentLogs(page) {
  const chunks = snapshotItems(page);
  if (chunks.length === 0) {
    return '<div class="empty">No agent logs.</div>';
  }
  return chunks
    .map(
      (chunk) => `
        <div class="log-row">
          <small>${escapeHtml(formatUnixMillis(chunk.collected_at_ms) || "unknown time")}</small>
          <code>${escapeHtml(chunk.line || "")}</code>
        </div>
      `,
    )
    .join("");
}

/** @param {readonly EnrollmentTokenView[]|null|undefined} tokens */
export function renderEnrollmentTokens(tokens) {
  if (!isArrayView(tokens) || tokens.length === 0) {
    return '<div class="empty">No enrollment tokens created.</div>';
  }
  return tokens
    .map((token) => {
      const revokedClass = token.revoked ? " revoked" : "";
      const expiresAt = token.expires_at_epoch
        ? new Date(token.expires_at_epoch * 1000).toLocaleString()
        : "unknown";
      const labels = token.default_labels || "no default labels";
      const remaining = token.remaining_uses ?? Math.max((token.max_uses ?? 0) - (token.used_count ?? 0), 0);
      return `
        <div class="token-row${revokedClass}">
          <span>
            <strong>${escapeHtml(token.id)}</strong>
            <small>${escapeHtml(labels)}</small>
          </span>
          <span class="status-pill ${token.revoked ? "revoked" : "active"}">${token.revoked ? "revoked" : "active"}</span>
          <small>${escapeHtml(remaining)} of ${escapeHtml(token.max_uses ?? 0)} use(s) left</small>
          <small>expires ${escapeHtml(expiresAt)}</small>
          <button type="button" data-revoke-token-id="${escapeHtml(token.id)}" ${token.revoked ? "disabled" : ""}>Revoke</button>
        </div>
      `;
    })
    .join("");
}

/** @param {import('./types/admin-view.js').RunbookControls} controls @returns {import('./types/api.js').RunbookJobInput} */
export function buildRunbookJobRequest({ agentId, selector = "", document, confirmed }) {
  const targetSelector = String(selector ?? "").trim();
  /** @type {string[]} */ const targetAgentIds=[];
  if (!targetSelector) {
    if(!agentId)throw new Error("Select an agent or enter a target selector before creating a runbook job.");
    targetAgentIds.push(agentId);
  }
  const runbookDocument = String(document ?? "").trim();
  if (!runbookDocument) {
    throw new Error("Paste a runbook document before creating a job.");
  }
  if (!confirmed) {
    throw new Error("Check Confirm runbook execution before creating the job.");
  }
  const jobId = `job-runbook-ui-${Date.now()}`;
  /** @type {import('./types/api.js').RunbookJobInput} */
  const request = {
    job_id: jobId,
    target_agent_ids: targetAgentIds,
    runbook_document: runbookDocument,
    timeout_seconds: 180,
    confirmed_high_risk: true,
    confirmed_by: "web-admin",
    expires_in_seconds: 300,
    nonce_prefix: jobId,
  };
  if (targetSelector) {
    request.selector = targetSelector;
  }
  return request;
}

/** @param {{source?:unknown}} controls */
export function buildPolicySaveRequest({ source }) {
  const policySource = String(source ?? "").trim();
  if (!policySource) {
    throw new Error("Paste a policy document before saving.");
  }
  return { source: policySource };
}

/** @param {{policyId?:string,agentId?:string}} controls */
export function buildPolicyAssignmentRequest({ policyId, agentId }) {
  if (!policyId) {
    throw new Error("Select a policy first.");
  }
  if (!agentId) {
    throw new Error("Select an agent first.");
  }
  return { agent_id: agentId };
}

/** @param {{policyId?:string,agentId?:string,intervalSeconds?:string}} controls */
export function buildPolicyScheduleRequest({ policyId, agentId, intervalSeconds }) {
  if (!policyId) {
    throw new Error("Select a policy first.");
  }
  if (!agentId) {
    throw new Error("Select an agent first.");
  }
  const interval_seconds = Number.parseInt(intervalSeconds ?? "", 10);
  if (!Number.isInteger(interval_seconds) || interval_seconds < 1) {
    throw new Error("Drift interval must be at least 1 second.");
  }
  return { agent_id: agentId, interval_seconds };
}

/** @param {CreatedEnrollmentView|null|undefined} result @param {string} [controllerUrl] @param {string} [agentName] */
export function renderCreatedEnrollmentToken(result, controllerUrl = "", agentName = "") {
  if (!result || !result.token) {
    return "Create a token to show the one-time value here.";
  }
  const url = controllerUrl || "https://fleet.example.com";
  const name = agentName || "agent-01";
  return [
    "One-time token:",
    result.token,
    "",
    "Agent init command:",
    `fleet agent init --url ${url} --token ${result.token} --name ${name}`,
  ].join("\n");
}

/** @param {{labels?:unknown,maxUses?:string,expiresInSeconds?:string}} controls */
export function buildEnrollmentTokenRequest({ labels, maxUses, expiresInSeconds }) {
  const max_uses = Number.parseInt(maxUses ?? "", 10);
  const expires_in_seconds = Number.parseInt(expiresInSeconds ?? "", 10);
  if (!Number.isInteger(max_uses) || max_uses < 1) {
    throw new Error("Max uses must be at least 1.");
  }
  if (!Number.isInteger(expires_in_seconds) || expires_in_seconds < 1) {
    throw new Error("Expiry must be at least 1 second.");
  }
  return {
    labels: String(labels ?? "").trim(),
    max_uses,
    expires_in_seconds,
  };
}

/** @param {string|undefined} value @param {string} label @param {number} minimum */
function parseIntegerControl(value, label, minimum) {
  const parsed = Number.parseInt(value ?? "", 10);
  if (!Number.isInteger(parsed) || parsed < minimum) {
    throw new Error(`${label} must be at least ${minimum}.`);
  }
  return parsed;
}

/** @param {unknown} value */
function parseAgentIds(value) {
  return String(value ?? "")
    .split(/[,\s]+/)
    .map((part) => part.trim())
    .filter(Boolean);
}

/** @param {{previousPublicKeyPath?:unknown,agentIds?:unknown,batchSize?:string,maxFailures?:string,ackTimeoutSeconds?:string}} controls @returns {import('./types/admin-view.js').StagedTrustInput} */
export function buildStagedTrustBundleRequest({
  previousPublicKeyPath = "",
  agentIds = "",
  batchSize,
  maxFailures,
  ackTimeoutSeconds,
}) {
  /** @type {import('./types/admin-view.js').StagedTrustInput} */
  const request = {
    batch_size: parseIntegerControl(batchSize, "Batch size", 1),
    max_failures: parseIntegerControl(maxFailures, "Max failures", 0),
    ack_timeout_seconds: parseIntegerControl(ackTimeoutSeconds, "Ack timeout", 1),
  };
  const previous_public_key_path = String(previousPublicKeyPath ?? "").trim();
  if (previous_public_key_path) {
    request.previous_public_key_path = previous_public_key_path;
  }
  const parsedAgentIds = parseAgentIds(agentIds);
  if (parsedAgentIds.length > 0) {
    request.agent_ids = parsedAgentIds;
  }
  return request;
}

/** @param {import('./types/admin-view.js').SigningStatusView|null|undefined} status */
export function renderControllerSigningRotationStatus(status) {
  if (!status || typeof status !== "object") {
    return '<div class="empty">No signing status loaded.</div>';
  }
  const rows = [
    ["Controller", status.controller_id],
    ["Persisted", status.persisted_record_present ? "yes" : "no"],
    ["State", status.persisted_state],
    ["Readiness", status.readiness],
    ["Bootstrap guard", status.bootstrap_guard],
    ["Agent trust", status.agent_trust_rollout],
    ["Active signing", status.active_signing_fingerprint_prefix],
    ["Selected signing", status.selected_signing_fingerprint_prefix],
    ["Old fingerprint", status.old_fingerprint_prefix],
    ["New fingerprint", status.new_fingerprint_prefix],
    ["Requested", formatUnixMillis(status.requested_at_ms)],
    ["Validated", formatUnixMillis(status.validated_at_ms)],
    ["Activated", formatUnixMillis(status.activated_at_ms)],
    ["Old verifies until", formatUnixMillis(status.old_key_verifies_until_ms)],
    ["Retired", formatUnixMillis(status.retired_at_ms)],
    ["Failed", formatUnixMillis(status.failed_at_ms)],
  ];
  return `
    <div class="detail-grid">
      ${rows
        .map(
          ([label, value]) => `
            <div>
              <small>${escapeHtml(label)}</small>
              <strong>${escapeHtml(formatOptional(value))}</strong>
            </div>
          `,
        )
        .join("")}
    </div>
  `;
}

/** @param {import('./types/admin-view.js').RolloutView|null|undefined} result */
export function renderStagedTrustBundleResult(result) {
  if (!result || typeof result !== "object") {
    return '<div class="empty">No staged rollout result.</div>';
  }
  const counts = [
    ["Targets", result.target_count ?? 0],
    ["Planned", result.planned_count ?? 0],
    ["Attempted", result.attempted_count ?? 0],
    ["Updated", result.updated_count ?? 0],
    ["Skipped", result.skipped_count ?? 0],
    ["Failed", result.failed_count ?? 0],
    ["Current", result.already_current_count ?? 0],
    ["Unavailable", result.unavailable_count ?? 0],
    ["Pending", result.pending_count ?? 0],
    ["Entries", result.entries_count ?? 0],
  ];
  const agentRows = isArrayView(result.agent_results)
    ? result.agent_results
        .map(
          (agent) => `
            <tr>
              <td>${escapeHtml(agent.agent_id || "")}</td>
              <td>${escapeHtml(agent.status || "unknown")}</td>
            </tr>
          `,
        )
        .join("")
    : "";
  return `
    <div class="detail-grid signing-grid">
      <div><small>Controller</small><strong>${escapeHtml(formatOptional(result.controller_id))}</strong></div>
      <div><small>Persisted state</small><strong>${escapeHtml(formatOptional(result.persisted_state))}</strong></div>
      <div><small>Rollout state</small><strong>${escapeHtml(formatOptional(result.rollout_state))}</strong></div>
      <div><small>Current fingerprint</small><strong>${escapeHtml(formatOptional(result.current_fingerprint_prefix))}</strong></div>
      <div><small>Previous fingerprint</small><strong>${escapeHtml(formatOptional(result.previous_fingerprint_prefix))}</strong></div>
    </div>
    <div class="preview-counts">
      ${counts.map(([label, value]) => `<span><strong>${escapeHtml(value)}</strong><small>${escapeHtml(label)}</small></span>`).join("")}
    </div>
    ${
      agentRows
        ? `<table class="data-table"><thead><tr><th>Agent</th><th>Status</th></tr></thead><tbody>${agentRows}</tbody></table>`
        : '<div class="empty">No agent results returned.</div>'
    }
  `;
}

/** @param {unknown} value */
export function parseCommandArgs(value) {
  return String(value ?? "")
    .split(/\s+/)
    .map((part) => part.trim())
    .filter(Boolean);
}

/** @param {import('./types/admin-view.js').CommandControls} controls @returns {import('./types/api.js').CommandJobInput} */
export function buildCommandJobRequest({ agentId, selector = "", program, args, confirmed }) {
  const targetSelector = String(selector ?? "").trim();
  /** @type {string[]} */ const targetAgentIds=[];
  if (!targetSelector) {
    if(!agentId)throw new Error("Select an agent or enter a target selector before running a command.");
    targetAgentIds.push(agentId);
  }
  if (!program || !String(program).trim()) {
    throw new Error("Enter a program to run, for example uptime.");
  }
  if (!confirmed) {
    throw new Error("Check Confirm high-risk execution before running the command.");
  }
  const jobId = `job-ui-${Date.now()}`;
  /** @type {import('./types/api.js').CommandJobInput} */
  const request = {
    job_id: jobId,
    target_agent_ids: targetAgentIds,
    program: String(program).trim(),
    args: isArrayView(args) ? args : parseCommandArgs(args),
    timeout_seconds: 30,
    confirmed_high_risk: true,
    confirmed_by: "web-admin",
    expires_in_seconds: COMMAND_JOB_EXPIRES_IN_SECONDS,
    nonce_prefix: jobId,
  };
  if (targetSelector) {
    request.selector = targetSelector;
  }
  return request;
}

/** @param {{selector?:unknown}} controls */
export function buildSelectorPreviewRequest({ selector }) {
  const targetSelector = String(selector ?? "").trim();
  if (!targetSelector) {
    throw new Error("Enter a target selector before previewing targets.");
  }
  return { selector: targetSelector };
}

/** @param {import('./types/admin-view.js').SelectorPreviewView|null|undefined} preview */
export function renderSelectorPreview(preview) {
  if (!preview || typeof preview !== "object") {
    return '<div class="empty">No selector preview.</div>';
  }
  const counts = [
    ["Matched", preview.matched_count ?? 0],
    ["Selected", preview.selected_count ?? 0],
    ["Disabled", preview.disabled_count ?? 0],
    ["Offline", preview.offline_count ?? 0],
  ];
  const warnings = isArrayView(preview.warnings) ? preview.warnings : [];
  const agents = isArrayView(preview.agents) ? preview.agents : [];
  const rows = agents
    .map((agent) => {
      const selected = Boolean(agent.selected_for_dispatch);
      const labels = isArrayView(agent.labels)
        ? agent.labels.map((label) => `${label.key}=${label.value}`).join(", ")
        : "";
      return `
        <tr>
          <td>${escapeHtml(agent.name || agent.agent_id || "")}</td>
          <td>${escapeHtml(agent.agent_id || "")}</td>
          <td>${escapeHtml(labels || "none")}</td>
          <td>${escapeHtml(agent.status || "unknown")}</td>
          <td><span class="status-pill ${selected ? "active" : "revoked"}">${selected ? "selected" : "excluded"}</span></td>
        </tr>
      `;
    })
    .join("");
  return `
    <div class="preview-counts">
      ${counts.map(([label, value]) => `<span><strong>${escapeHtml(value)}</strong><small>${escapeHtml(label)}</small></span>`).join("")}
    </div>
    ${warnings.map((warning) => `<div class="preview-warning">${escapeHtml(warning.message || warning.code || "preview warning")}</div>`).join("")}
    ${
      rows
        ? `<table class="data-table"><thead><tr><th>Name</th><th>Agent</th><th>Labels</th><th>Status</th><th>Dispatch</th></tr></thead><tbody>${rows}</tbody></table>`
        : '<div class="empty">No matching agents.</div>'
    }
  `;
}

/** @param {{selected_count?:unknown}|null|undefined} preview */
export function selectorPreviewSelectedCount(preview) {
  const selectedCount = Number(preview?.selected_count ?? 0);
  return Number.isFinite(selectedCount) && selectedCount > 0 ? selectedCount : 0;
}

/** @param {readonly OutputChunkView[]|null|undefined} chunks @param {import('./types/admin-view.js').JobOutputOptions} [options] */
export function renderJobOutput(chunks, { jobId = "", job = null } = {}) {
  if (!isArrayView(chunks) || chunks.length === 0) {
    return renderJobOutputStatus(job || { id: jobId, status: "success", dispatch_state: "completed" }, {
      jobId,
    });
  }
  const lines = [];
  if (jobId) {
    lines.push(`Job: ${jobId}`);
  }
  if (job) {
    lines.push(`Status: ${job.status || "unknown"}`);
    lines.push(`Dispatch: ${job.dispatch_state || "unknown"}`);
  }
  lines.push(`Output chunks: ${chunks.length}`, "");
  for (const chunk of chunks) {
    const sequence = Number.isFinite(chunk?.sequence) ? ` #${chunk.sequence}` : "";
    const prefix = `[${chunk?.agent_id || "agent"} ${chunk?.stream || "stdout"}${sequence}]`;
    const data = String(chunk?.data ?? "");
    if (data.includes("\n")) {
      lines.push(prefix, data.replace(/\n$/, ""));
    } else {
      lines.push(`${prefix} ${data}`);
    }
  }
  return lines.join("\n");
}

/** @param {import('./types/admin-view.js').JobStatusOptions} [options] */
export function renderJobOutputWaiting({ jobId = "", attempt = 0, maxAttempts = JOB_OUTPUT_POLL_ATTEMPTS } = {}) {
  return renderJobOutputStatus(
    { id: jobId, status: "queued", dispatch_state: "created", target_agents: [] },
    { jobId, attempt, maxAttempts },
  );
}

/** @param {JobView|null|undefined} job @param {import('./types/admin-view.js').JobStatusOptions} [options] */
export function renderJobOutputStatus(
  job,
  { jobId = "", attempt = 0, maxAttempts = JOB_OUTPUT_POLL_ATTEMPTS, paused = false, observing = true } = {},
) {
  const resolvedJobId = job?.id || jobId;
  const lines = [];
  if (resolvedJobId) {
    lines.push(`Job: ${resolvedJobId}`);
  }
  const progress = attempt > 0 ? ` (${attempt}/${maxAttempts})` : "";
  lines.push(`Status: ${job?.status || "unknown"}`);
  lines.push(`Dispatch: ${job?.dispatch_state || "unknown"}`);
  lines.push(jobStatusMessage(job));
  const targetSummary = jobTargetSummary(job);
  if (targetSummary) {
    lines.push(`Targets: ${targetSummary}`);
  }
  const expiresAt = formatUnixMillis(job?.expires_at_ms);
  if (expiresAt) {
    lines.push(`Expires at: ${expiresAt}`);
  }
  if (observing && !paused && !isTerminalJob(job)) {
    if (isApprovalPendingJob(job)) {
      lines.push("Use the Approvals section in Run or Runbooks before output can appear.");
    } else {
      lines.push(`Polling job output${progress}.`);
    }
  }
  if (paused) {
    lines.push("Polling paused. Refresh or select the job again to continue.");
  }
  return lines.join("\n");
}

/** @param {import('./types/admin-view.js').JobStatusOptions} [options] */
export function renderJobOutputEmpty({ jobId = "", maxAttempts = JOB_OUTPUT_POLL_ATTEMPTS } = {}) {
  return renderJobOutputStatus(
    { id: jobId, status: "success", dispatch_state: "completed", target_agents: [] },
    { jobId, maxAttempts },
  );
}

/** @param {JobView|null|undefined} job */
export function jobStatusMessage(job) {
  const status = String(job?.status || "").toLowerCase();
  const dispatchState = String(job?.dispatch_state || "").toLowerCase();
  const reason = job?.last_error ? ` Reason: ${job.last_error}` : "";
  if (status === "pending_approval") {
    return `Approval required before dispatch.${reason}`;
  }
  if (dispatchState === "created") {
    return "Job created. Checking dispatch state.";
  }
  if (dispatchState === "queued") {
    return `Queued until agent reconnects.${reason}`;
  }
  if (dispatchState === "delivered" || dispatchState === "running" || status === "running") {
    return `Running on agent. Waiting for output.${reason}`;
  }
  if (dispatchState === "completed" || status === "success") {
    return "Completed with no output.";
  }
  if (dispatchState === "partial_success" || status === "partial_success") {
    return "Completed with mixed results. Check each Agent's Assignment.";
  }
  if (dispatchState === "expired" || status === "expired") {
    return `Expired before delivery or completion.${reason} Create a new job after the agent reconnects.`;
  }
  if (dispatchState === "canceled" || status === "canceled") {
    return `Canceled before completion.${reason} Check audit entries before retrying.`;
  }
  if (dispatchState === "rejected") {
    return `Rejected by controller policy.${reason} Review confirmation, target state, or audit entries before retrying.`;
  }
  if (dispatchState === "failed" || status === "failed") {
    if (isUnknownExecutionOutcome(job?.last_error)) {
      return `${UNKNOWN_EXECUTION_OUTCOME}${reason} Do not assume success or repeat the command without checking its effects.`;
    }
    return `Job failed.${reason} Review job output or audit entries before retrying.`;
  }
  return `Job state is ${dispatchState || status || "unknown"}. Refresh jobs or check controller logs.`;
}

/** @param {JobView|null|undefined} job */
export function isTerminalJob(job) {
  const status = String(job?.status || "").toLowerCase();
  const dispatchState = String(job?.dispatch_state || "").toLowerCase();
  return TERMINAL_JOB_STATUSES.has(status) || TERMINAL_DISPATCH_STATES.has(dispatchState);
}

/** @param {JobView|null|undefined} job */
export function isApprovalPendingJob(job) {
  const status = String(job?.status || "").toLowerCase();
  const dispatchState = String(job?.dispatch_state || "").toLowerCase();
  return status === "pending_approval" || dispatchState === "pending_approval";
}

/** @param {string} action @param {{job_id?:unknown}|null|undefined} decision */
export function approvalDecisionJobToPoll(action, decision) {
  if (action !== "approve") {
    return "";
  }
  return String(decision?.job_id || "").trim();
}

/** @param {JobView|null|undefined} job */
function jobTargetSummary(job) {
  const targets = isArrayView(job?.target_agents) ? job.target_agents : [];
  if (targets.length === 0) {
    return "";
  }
  return targets
    .map((target) => {
      const connected = target?.connected ? "connected" : "disconnected";
      const revoked = target?.revoked ? ", revoked" : "";
      return `${target?.agent_id || "agent"} ${target?.status || "unknown"} ${connected}${revoked}`;
    })
    .join("; ");
}

/** @param {string} path @param {number} status */
export function formatApiError(path, status) {
  if (status === 401) {
    return "Your login expired or was revoked. Sign in again.";
  }
  if (status === 403) {
    return "Your account does not have permission for this action.";
  }
  if (status === 404) {
    return `${path} was not found. Refresh the list and select an existing resource.`;
  }
  if (status === 409) {
    return `${path} conflicted with existing controller state. Refresh before retrying.`;
  }
  return `${path} returned ${status}`;
}

/** @param {string} message @param {string} [kind] */
function setStatus(message, kind = "") {
  const element = requireAdminElement("section", "#status");
  element.textContent = message;
  element.className = `status ${kind}`.trim();
}

/** @param {string} jobId */
function setAuditJob(jobId) {
  auditJobId = jobId;
  auditRead = null;
  state.auditCursor = "";
  state.auditItems = [];
  const scope = findAdminElement("p", "#audit-job-scope");
  if (scope) {
    scope.textContent = jobId ? `Job: ${jobId}` : "";
    scope.hidden = !jobId;
  }
  const filter = findAdminElement("div", "#audit-category-filter");
  if (filter) filter.hidden = Boolean(jobId);
  const status = findAdminElement("p", "#audit-page-status");
  if (status) status.textContent = "";
  const list = findAdminElement("div", "#audit-list");
  if (list) list.textContent = "";
  const more = findAdminElement("button", "#load-more-audit");
  if (more) more.disabled = true;
}

async function loadAuditPage({ append = false } = {}) {
  syncAdminTokenFromInput({ requireToken: true });
  if (append && (auditRead || !state.auditCursor)) return;
  const jobId = auditJobId;
  const category = jobId ? "" : findAdminElement("select", "#audit-category")?.value || "";
  const read = {};
  auditRead = read;
  const status = findAdminElement("p", "#audit-page-status");
  const more = findAdminElement("button", "#load-more-audit");
  if (status) status.textContent = jobId ? "Loading audit events…" : "";
  try {
    const page = parseViewPage(await api.exportAudit({
      category, limit: 50, before: append ? state.auditCursor : "",
    }), isAuditView, "Audit");
    if (auditRead !== read) return;
    if (!page) throw new Error("Audit events could not be loaded.");
    const events = snapshotItems(page);
    const items = jobId ? events.filter(event => event.target === jobId) : events;
    state.auditItems = append ? [...state.auditItems, ...items] : [...items];
    state.auditCursor = page.next_cursor || "";
    const emptySoFar = Boolean(jobId && !state.auditItems.length && state.auditCursor);
    requireAdminElement("div", "#audit-list").innerHTML = emptySoFar ? "" : renderAudit(state.auditItems, jobId);
    if (status) {
      status.textContent = emptySoFar ? "No matching events on the pages read so far. Select Load more to continue." : "";
    }
    if (more) {
      if (!state.auditCursor && document.activeElement === more) {
        findAdminElement("button", "#refresh-audit")?.focus({ preventScroll: true });
      }
      more.disabled = !state.auditCursor;
    }
  } catch (error) {
    if (auditRead !== read) return;
    if (status && jobId) status.textContent = "Audit events could not be loaded. Retry the request.";
    throw error;
  } finally {
    if (auditRead === read) auditRead = null;
  }
}

/** @param {unknown} error */
function showUiError(error) {
  if (isViewRecord(error) && error.name === "AbortError") return;
  setStatus(error instanceof Error ? error.message : "The request could not be completed.", "error");
}

function readAdminTokenInput() {
  return normalizeAdminToken(findAdminElement("input", "#admin-token")?.value || "");
}

/** @param {unknown} value @returns {value is Record<string,unknown>} */
function isViewRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** @param {unknown} value @returns {value is string} */
function isViewText(value) { return typeof value === "string"; }
/** @param {unknown} value @returns {value is number} */
function isViewNumber(value) { return typeof value === "number" && Number.isFinite(value); }
/** @param {unknown} value @returns {value is boolean} */
function isViewBoolean(value) { return typeof value === "boolean"; }
/** @param {unknown} value */
function isNullableText(value) { return value === null || isViewText(value); }
/** @param {unknown} value */
function isNullableNumber(value) { return value === null || isViewNumber(value); }

/** @template T @param {unknown} value @param {(item:unknown)=>item is T} check @returns {value is T[]} */
function isViewArray(value, check) { return Array.isArray(value) && value.every(check); }

/** @param {Record<string,unknown>} value @param {readonly string[]} fields @param {(field:unknown)=>boolean} check */
function optionalViewFields(value, fields, check) {
  return fields.every(key => value[key] === undefined || check(value[key]));
}

/** @template T @param {unknown} value @param {(item:unknown)=>item is T} check @param {string} label @returns {T[]} */
function parseViewArray(value, check, label) {
  if (!isViewArray(value, check)) throw new Error(`Invalid ${label} response.`);
  return value;
}

/** @template T @param {unknown} value @param {(item:unknown)=>item is T} check @param {string} label @returns {T} */
function parseViewValue(value, check, label) {
  if (!check(value)) throw new Error(`Invalid ${label} response.`);
  return value;
}

/** @template T @param {unknown} value @param {(item:unknown)=>item is T} check @param {string} label @returns {T|null} */
function parseOptionalView(value, check, label) {
  return value === null ? null : parseViewValue(value,check,label);
}

/** @template T @param {unknown} value @param {(item:unknown)=>item is T} check @param {string} label @returns {import('./types/admin-view.js').MetadataPage<T>|null} */
function parseViewPage(value, check, label) {
  if (value === null) return null;
  if (!isViewRecord(value) || !isViewArray(value.items,check)
      || !optionalViewFields(value,["next_cursor"],isNullableText)) throw new Error(`Invalid ${label} response.`);
  return {items:value.items,...(typeof value.next_cursor === "string" || value.next_cursor === null ? {next_cursor:value.next_cursor} : {})};
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').LabelView} */
function isLabelView(value) {
  return isViewRecord(value) && isViewText(value.key) && isViewText(value.value);
}

/** @param {unknown} value @returns {value is AgentView} */
function isAgentView(value) {
  return isViewRecord(value) && isViewText(value.id)
    && optionalViewFields(value,["name","status"],isViewText)
    && optionalViewFields(value,["os","arch","hostname"],isNullableText)
    && optionalViewFields(value,["last_seen_age_seconds","capability_reported_at_ms"],isNullableNumber)
    && optionalViewFields(value,["connected","revoked"],isViewBoolean)
    && optionalViewFields(value,["labels"],field=>isViewArray(field,isLabelView))
    && optionalViewFields(value,["assigned_policy_ids","capabilities"],field=>isViewArray(field,isViewText));
}

/** @param {unknown} value @returns {value is TargetView} */
function isTargetView(value) {
  return isViewRecord(value)
    && optionalViewFields(value,["agent_id","status"],isViewText)
    && optionalViewFields(value,["assignment_status","task_id","last_error"],isNullableText)
    && optionalViewFields(value,["connected","revoked"],isViewBoolean);
}

/** @param {unknown} value @returns {value is ArtifactView} */
function isArtifactView(value) {
  return isViewRecord(value)
    && optionalViewFields(value,["artifact_id","job_id","agent_id","task_id","retention_class","checksum_sha256"],isViewText)
    && optionalViewFields(value,["size_bytes"],isViewNumber)
    && optionalViewFields(value,["content_bytes"],Array.isArray);
}

/** @param {unknown} value @returns {value is import('./types/api.js').CatalogReference} */
function isCatalogReference(value) {
  return isViewRecord(value) && ["source_id","commit","path","checksum"].every(key=>isViewText(value[key]));
}

/** @param {unknown} value @returns {value is JobView} */
function isJobView(value) {
  return isViewRecord(value) && isViewText(value.id) && isViewText(value.status)
    && optionalViewFields(value,["dispatch_state"],isViewText)
    && optionalViewFields(value,["command_program","last_error"],isNullableText)
    && optionalViewFields(value,["target_count"],isViewNumber)
    && optionalViewFields(value,["expires_at_ms"],isNullableNumber)
    && optionalViewFields(value,["command_args","target_agent_ids"],field=>isViewArray(field,isViewText))
    && optionalViewFields(value,["target_agents"],field=>isViewArray(field,isTargetView))
    && optionalViewFields(value,["rendered_artifacts"],field=>isViewArray(field,isArtifactView))
    && optionalViewFields(value,["assignment_summary"],field=>field===null||(isViewRecord(field)&&Object.values(field).every(isViewNumber)))
    && optionalViewFields(value,["catalog_provenance"],field=>field===null||isCatalogReference(field));
}

/** @param {unknown} value @returns {value is ApprovalView} */
function isApprovalView(value) {
  return isViewRecord(value) && isViewText(value.id)
    && optionalViewFields(value,["job_id","status","reason"],isViewText)
    && optionalViewFields(value,["expires_at_ms"],isNullableNumber);
}

/** @param {unknown} value @returns {value is RemediationView} */
function isRemediationView(value) {
  return isViewRecord(value) && isViewText(value.id)
    && optionalViewFields(value,["policy_id","policy_name","agent_id","runbook_ref","risk_summary","status","lifecycle_source"],isViewText)
    && optionalViewFields(value,["job_id","verification_job_id","origin_drift_report_id","verification_assignment_status","verification_evidence_status","legacy_state"],isNullableText)
    && optionalViewFields(value,["updated_at_ms"],isNullableNumber);
}

/** @param {unknown} value @returns {value is PolicyView} */
function isPolicyView(value) {
  return isViewRecord(value) && isViewText(value.id) && optionalViewFields(value,["name"],isViewText)
    && optionalViewFields(value,["version"],field=>isViewText(field)||isViewNumber(field));
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').PolicyAssignmentView} */
function isPolicyAssignmentView(value) {
  return isViewRecord(value) && optionalViewFields(value,["policy_id"],isViewText)
    && optionalViewFields(value,["assigned_at_ms"],isNullableNumber);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').EnrollmentTokenView} */
function isEnrollmentView(value) {
  return isViewRecord(value) && isViewText(value.id)
    && optionalViewFields(value,["revoked"],isViewBoolean)
    && optionalViewFields(value,["expires_at_epoch"],isNullableNumber)
    && optionalViewFields(value,["remaining_uses","max_uses","used_count"],isViewNumber);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').AuditView} */
function isAuditView(value) {
  return isViewRecord(value) && optionalViewFields(value,["category","action","actor","target","value_kind"],isViewText);
}

/** @param {unknown} value @returns {value is OutputChunkView} */
function isOutputChunkView(value) {
  return isViewRecord(value) && optionalViewFields(value,["agent_id","stream"],isViewText);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').DiskPartitionView} */
function isDiskPartitionView(value) {
  return isViewRecord(value) && optionalViewFields(value,["name","kind"],isViewText);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').DiskDeviceView} */
function isDiskDeviceView(value) {
  return isViewRecord(value) && isDiskPartitionView(value) && optionalViewFields(value,["partitions"],field=>isViewArray(field,isDiskPartitionView));
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').MountView} */
function isMountView(value) {
  return isViewRecord(value) && optionalViewFields(value,["source","mount_point","fs_type"],isViewText);
}

/** @param {unknown} value @returns {value is TelemetryBody} */
function isTelemetryBody(value) {
  if (!isViewRecord(value) || !optionalViewFields(value,["os","arch","hostname"],isViewText)
      || !optionalViewFields(value,["cpu","memory","disk","network","process","service"],field=>field===null||isViewRecord(field))) return false;
  if (isViewRecord(value.disk) && (!optionalViewFields(value.disk,["devices"],field=>isViewArray(field,isDiskDeviceView))
      || !optionalViewFields(value.disk,["mounts"],field=>isViewArray(field,isMountView)))) return false;
  return !isViewRecord(value.network) || optionalViewFields(value.network,["interfaces"],Array.isArray);
}

/** @param {unknown} value @returns {value is SnapshotView} */
function isSnapshotView(value) {
  return isViewRecord(value) && optionalViewFields(value,["body"],field=>field===null||isTelemetryBody(field));
}

/** @param {unknown} value @returns {value is DriftView} */
function isDriftView(value) {
  return isViewRecord(value) && optionalViewFields(value,["status","policy_name","report_id"],isViewText)
    && optionalViewFields(value,["acknowledged_by","resolution_job_id"],isNullableText)
    && optionalViewFields(value,["acknowledged","resolved"],isViewBoolean);
}

/** @param {unknown} value @returns {value is AgentLogView} */
function isAgentLogView(value) {
  return isViewRecord(value) && optionalViewFields(value,["line"],isViewText);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').SelectorPreviewView} */
function isSelectorPreviewView(value) {
  return isViewRecord(value)
    && optionalViewFields(value,["matched_count","selected_count","disabled_count","offline_count"],isViewNumber)
    && optionalViewFields(value,["warnings"],field=>isViewArray(field,isPreviewWarning))
    && optionalViewFields(value,["agents"],field=>isViewArray(field,isPreviewAgent));
}

/** @param {unknown} value @returns {value is NonNullable<import('./types/admin-view.js').SelectorPreviewView['warnings']>[number]} */
function isPreviewWarning(value) {
  return isViewRecord(value) && optionalViewFields(value,["message","code"],isViewText);
}

/** @param {unknown} value @returns {value is NonNullable<import('./types/admin-view.js').SelectorPreviewView['agents']>[number]} */
function isPreviewAgent(value) {
  return isViewRecord(value) && optionalViewFields(value,["agent_id","name","status"],isViewText)
    && optionalViewFields(value,["labels"],labels=>isViewArray(labels,isLabelView))
    && optionalViewFields(value,["selected_for_dispatch"],isViewBoolean);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').CreatedEnrollmentView} */
function isCreatedEnrollmentView(value) {
  return isViewRecord(value) && isViewText(value.id) && isViewText(value.token);
}

/** @param {unknown} value @returns {value is {expired_count:number}} */
function isExpiredApprovalsView(value) {
  return isViewRecord(value) && isViewNumber(value.expired_count);
}

/** @param {unknown} value @returns {value is NonNullable<import('./types/admin-view.js').RolloutView['agent_results']>[number]} */
function isRolloutAgent(value) {
  return isViewRecord(value) && optionalViewFields(value,["agent_id","status"],isViewText);
}

/** @param {unknown} value @returns {value is import('./types/admin-view.js').RolloutView} */
function isRolloutView(value) {
  return isViewRecord(value) && optionalViewFields(value,["agent_results"],field=>isViewArray(field,isRolloutAgent));
}

/** @param {unknown} value @returns {import('./types/admin-view.js').RemediationActionView} */
function parseRemediationAction(value) {
  if (!isViewRecord(value) || !optionalViewFields(value,["job_id"],isNullableText)
      || !optionalViewFields(value,["assignment_count"],isViewNumber)) throw new Error("Invalid Remediation response.");
  const remediation=parseViewValue(value.remediation === undefined ? value : value.remediation,isRemediationView,"Remediation");
  const approval=value.approval === undefined ? undefined : parseViewValue(value.approval,isApprovalView,"Approval");
  return {remediation,...(approval?{approval}:{}),
    ...(typeof value.job_id === "string" || value.job_id === null ? {job_id:value.job_id} : {}),
    ...(typeof value.assignment_count === "number" ? {assignment_count:value.assignment_count} : {})};
}

/** Reads text controls without coercing a File into an executable program, path or selector.
 * @param {FormData} data @param {string} name @returns {string|undefined}
 */
function formText(data, name) {
  const value=data.get(name);
  if (value === null) return undefined;
  if (typeof value !== "string") throw new Error("This form requires text fields.");
  return value;
}

/** @param {unknown} value @returns {value is import('./types/catalog.js').CatalogActionApi} */
function isCatalogActionApi(value) {
  return isViewRecord(value) && ["registerCatalogSource","startCatalogSync","activateCatalogRevision","getCatalogSyncOperation"].every(key=>typeof value[key] === "function");
}

/** @param {unknown} value */
function requireCatalogActionApi(value) { return parseViewValue(value,isCatalogActionApi,"Catalog action API"); }

/** @param {unknown} value @returns {value is import('./types/catalog.js').CatalogJobApi} */
function isCatalogJobApi(value) {
  return isViewRecord(value) && ["getCatalogDocumentDetail","previewSelector","createCatalogRunbookJob","getJob"].every(key=>typeof value[key] === "function");
}

/** @param {unknown} value */
function requireCatalogJobApi(value) { return parseViewValue(value,isCatalogJobApi,"Catalog Job API"); }

/** @param {unknown} value @returns {value is import('./types/admin-dom.js').PanelRow} */
function isPanelRow(value) {
  return isViewRecord(value) && isViewRecord(value.dataset)
    && Object.values(value.dataset).every(field=>field === undefined || isViewText(field))
    && isViewRecord(value.classList) && typeof value.classList.toggle === "function"
    && typeof value.setAttribute === "function";
}

/** @param {unknown} value @returns {value is {closest(selector:string):unknown}} */
function isPanelDelegate(value) {
  return isViewRecord(value) && typeof value.closest === "function";
}

/** @param {Event} event @param {string} selector */
function delegatedPanelRow(event, selector) {
  if (!isPanelDelegate(event.target)) return null;
  const row=event.target.closest(selector);
  return isPanelRow(row) ? row : null;
}

/** @param {unknown} value @returns {value is import('./types/admin-dom.js').PanelSubmitter} */
function isPanelSubmitter(value) {
  return isViewRecord(value) && isViewText(value.value) && typeof value.focus === "function";
}

/** @param {unknown} error */
function errorStatus(error) {
  return isViewRecord(error) && typeof error.status === "number" ? error.status : null;
}

/** @param {unknown} value @param {string} jobId @returns {import('./types/admin-view.js').DirectCreatedView} */
function parseDirectCreated(value, jobId) {
  if (!isViewRecord(value) || value.job_id !== jobId || typeof value.status !== "string"
      || (value.approval_request_id !== undefined && value.approval_request_id !== null && typeof value.approval_request_id !== "string")
      || (value.target_count !== undefined && (typeof value.target_count !== "number" || !Number.isSafeInteger(value.target_count) || value.target_count < 0))) {
    throw new Error("Invalid submission response.");
  }
  return { job_id: jobId, status: value.status,
    ...(typeof value.approval_request_id === "string" || value.approval_request_id === null ? {approval_request_id:value.approval_request_id} : {}),
    ...(typeof value.target_count === "number" ? {target_count:value.target_count} : {}) };
}

/**
 * Owns one direct command/Runbook submission and a metadata-only uncertain ID.
 * It never retains or replays the command body, and never changes a server Job.
 * @template {{job_id:string}} Body
 * @param {import('./types/admin-view.js').DirectSubmissionOptions<Body>} options
 */
export function createDirectJobSubmission({ createJob, getJob, onChange = () => {}, clock = globalThis }) {
  let authenticated = false, generation = 0, owner = {}, disposed = false;
  /** @type {AbortController|null} */ let pending = null;
  /** @type {import('./types/admin-view.js').DirectSubmissionPhase} */ let phase = "idle";
  let jobId = "";
  /** @returns {Readonly<import('./types/admin-view.js').DirectSubmissionView>} */
  const snapshot = () => Object.freeze({ phase, jobId,
    canSubmit: authenticated && !disposed && !pending && !["unknown", "submitting", "checking"].includes(phase),
    canCheck: authenticated && !disposed && !pending && Boolean(jobId) && ["unknown", "created", "missing"].includes(phase) });
  /** @param {object} token */
  const current = token => !disposed && authenticated && owner === token;
  function publish() {
    try { onChange(snapshot()); return !disposed; }
    catch { disposed = true; pending?.abort(); return false; }
  }
  /** @template T @param {(signal:AbortSignal)=>Promise<T>} effect @param {object} token @returns {Promise<T>} */
  async function request(effect, token) {
    if (!current(token)) throw new DOMException("Authentication changed.", "AbortError");
    const controller = new AbortController();
    pending = controller;
    const deadline = clock.setTimeout(() => controller.abort(new DOMException("Submission timed out.", "TimeoutError")), 10000);
    /** @type {(()=>void)|undefined} */ let abort;
    /** @type {Promise<never>} */
    const canceled = new Promise((_, reject) => {
      abort = () => reject(controller.signal.reason);
      controller.signal.addEventListener("abort", abort, { once: true });
    });
    try {
      return await Promise.race([Promise.resolve().then(() => {
        controller.signal.throwIfAborted(); return effect(controller.signal);
      }), canceled]);
    } finally {
      clock.clearTimeout(deadline); if (abort) controller.signal.removeEventListener("abort", abort);
      if (pending === controller) pending = null;
    }
  }
  return {
    getSnapshot: snapshot,
    /** @param {{authenticated:boolean,authGeneration?:number}} next */
    setContext(next) {
      if (disposed || (authenticated === next.authenticated && generation === (next.authGeneration ?? 0))) return;
      owner = {}; pending?.abort(new DOMException("Authentication changed.", "AbortError")); pending = null;
      if (phase === "submitting" || phase === "checking") phase = "unknown";
      if (phase !== "unknown") { phase = "idle"; jobId = ""; }
      authenticated = next.authenticated; generation = next.authGeneration ?? 0; publish();
    },
    /** @param {Body} body */
    async submit(body) {
      if (!snapshot().canSubmit) return null;
      if (typeof body?.job_id !== "string" || !body.job_id) throw new Error("A Job ID is required.");
      const token = owner;
      jobId = body.job_id; phase = "submitting";
      if (!publish() || !current(token)) return null;
      try {
        const response = await request(signal => createJob(body, { signal }), token);
        if (!current(token)) return null;
        const created = parseDirectCreated(response, jobId);
        phase = "created"; return publish() && current(token) ? created : null;
      } catch (error) {
        if (current(token)) {
          phase = [400, 401, 403, 404, 422].includes(errorStatus(error) ?? 0) ? "rejected" : "unknown";
          publish();
        }
        return null;
      }
    },
    async check() {
      if (!snapshot().canCheck) return null;
      const token = owner, id = jobId;
      phase = "checking"; if (!publish() || !current(token)) return null;
      try {
        const job = await request(signal => getJob(id, { signal }), token);
        if (!current(token)) return null;
        const stored = parseObservedJob(job, id);
        phase = "created"; return publish() && current(token) ? stored : null;
      } catch (error) {
        if (current(token)) { phase = errorStatus(error) === 404 ? "missing" : "unknown"; publish(); }
        return null;
      }
    },
    dispose() { if (disposed) return; disposed = true; owner = {}; pending?.abort(); pending = null; },
  };
}

/** @param {'command'|'runbook'} kind @param {Readonly<import('./types/admin-view.js').DirectSubmissionView>} view */
function renderDirectSubmission(kind, view) {
  if (typeof document === "undefined") return;
  const messages = {
    idle: "No submission yet.", submitting: "Submitting Job ", checking: "Checking stored Job ",
    unknown: "Outcome unknown. Check stored Job before submitting again: ",
    created: "Stored Job: ", missing: "No stored Job found. A new submission requires your action: ",
    rejected: "Submission rejected: ",
  };
  const status = findAdminElement("p", "#" + kind + "-submission-status");
  if (status) status.textContent = messages[view.phase] + view.jobId;
  const check = findAdminElement("button", "#" + kind + "-check-submission");
  if (check) { check.hidden = !view.jobId; check.disabled = !view.canCheck; }
}


let lastAccountGeneration = -1;
let selectedAccountId = "";
let accountRows = "", tokenRows = "";
/** @type {HTMLElement|null} */ let onceReturnFocus = null;
let settingsSection = "account";

function clearOnceSecret(restoreFocus = false) {
  if (typeof document === "undefined") return;
  const input = findAdminElement("input", "#once-secret");
  if (input) { input.value = ""; input.type = "password"; }
  const panel = findAdminElement("section", "#once-secret-panel");
  if (panel) panel.hidden = true;
  findAdminElement("button", "#reveal-once-secret")?.setAttribute("aria-pressed", "false");
  const reveal = findAdminElement("button", "#reveal-once-secret");
  if (reveal) reveal.textContent = "Show value";
  const target = onceReturnFocus;
  onceReturnFocus = null;
  if (restoreFocus) {
    if (target?.isConnected && (!("disabled" in target) || !target.disabled) && target.getClientRects().length) target.focus({preventScroll:true});
    else findAdminElement("input", "#login-username")?.focus({preventScroll:true});
  }
}
/** @param {Readonly<import('./types/accounts.js').OnceDelivery>} value */
function showOnceSecret(value) {
  const active = document.activeElement;
  const target = onceReturnFocus || (isAdminHtml(active) ? active : null);
  clearOnceSecret();
  onceReturnFocus = target;
  const input = requireAdminElement("input", "#once-secret");
  input.value = value.value;
  requireAdminElement("h2", "#once-secret-title").textContent = value.kind + " — shown once";
  requireAdminElement("p", "#once-secret-help").textContent = "Expires " + new Date(value.expiresAt * 1000).toLocaleString()
    + ". Copy it now and deliver setup/reset codes privately. Fleet cannot show it again.";
  requireAdminElement("p", "#once-secret-feedback").textContent = "";
  requireAdminElement("section", "#once-secret-panel").hidden = false;
  input.focus({ preventScroll: true });
}
function clearProtectedAccountView() {
  closeAgentRevokeDialog();
  pendingAgentRevocation = null;
  pendingDecisions.clear();
  agentInventoryVersion++;
  clearAgentPanels();
  for (const id of ["policy-target", "runbook-result", "remediation-result", "created-enrollment-token", "overview-summary",
    "signing-rotation-status", "staged-trust-bundle-result", "selected-admin-user", "agent-count"]) {
    const element = document.getElementById(id);
    if (element) element.textContent = "";
  }
  const inactive={route:"",authenticated:false,authGeneration:api.getAuthGeneration(),agentId:""};
  controllerStorageReader?.setContext(inactive);agentStorageReader?.setContext(inactive);
  agentDetailOwner = {};
  loadedJobs = null;
  requireAdminElement("input", "#job-id-filter").value = "";
  requireAdminElement("p", "#job-filter-status").textContent = "";
  const agentFilter = requireAdminElement("input", "#agent-filter");
  agentFilter.value = "";
  agentFilter.disabled = true;
  requireAdminElement("p", "#agent-filter-status").textContent = "";
  state.token = ""; state.agents = []; state.policies = []; state.remediations = [];
  state.selectedAgentId = ""; state.selectedPolicyId = ""; state.selectedRemediationId = "";
  setAuditJob("");
  state.createdEnrollmentToken = null;
  selectedAccountId = ""; accountRows = ""; tokenRows = "";
  settingsSection = "account";
  for (const id of ["admin-token", "login-password", "setup-code", "setup-password"]) {
    const field = findAdminElement("input", "#" + id); if (field) field.value = "";
  }
  for (const id of ["agents-list", "agent-detail", "jobs-list", "approvals-list", "policies-list", "remediations-list", "audit-list", "enrollment-tokens-list", "admin-users-list", "personal-tokens-list"]) {
    const element = document.querySelector("#" + id); if (element) element.textContent = "Authenticate to load current data.";
  }
  for (const form of adminElements("form", ".account-form")) {
    for (const input of adminElements("input", "input[type=\"password\"]", form)) input.value = "";
  }
  for (const id of ["run-command-form", "runbook-form", "remediation-form", "enrollment-token-form", "staged-trust-bundle-form", "policy-form", "edit-admin-user-form", "create-admin-user-form", "personal-token-form"]) findAdminElement("form", "#" + id)?.reset();
  requireAdminElement("div", "#command-argument-fields").replaceChildren();
  showCommandArgumentMode();
  commandTargets.reset();
  runbookTargets.reset();
  syncDirectAgents();
}
/** @param {Readonly<import('./types/accounts.js').AccountState>} view */
function canExecuteJobs(view) {
  return view.user ? view.user.role !== "viewer" : view.mode === "legacy";
}

/** @param {Readonly<import('./types/accounts.js').AccountState>} view */
function canManageController(view) {
  return view.user ? view.user.role === "owner" || view.user.role === "admin" : view.mode === "legacy";
}

/** @param {Readonly<import('./types/accounts.js').AccountState>} view */
function onAccountState(view) {
  if (typeof document === "undefined") return;
  if (lastAccountGeneration !== api.getAuthGeneration()) {
    lastAccountGeneration = api.getAuthGeneration(); clearProtectedAccountView();
  }
  const user = view.user;
  const active = user !== null;
  const legacy = view.mode === "legacy";
  requireAdminElement("form", "#admin-auth").hidden = !legacy;
  requireAdminElement("div", "#personal-account-header").hidden = !active;
  requireAdminElement("section", "#personal-login").hidden = view.mode !== "personal" || active;
  requireAdminElement("section", "#local-owner-required").hidden = view.mode !== "local_setup_required";
  requireAdminElement("section", "#admin-workspace").hidden = !active && !legacy;
  requireAdminElement("header", ".page-heading").hidden = !active && !legacy;
  const error = requireAdminElement("section", "#account-error");
  error.hidden = !view.error; error.textContent = view.error?.message || "";
  const current = requireAdminElement("a", "#current-admin-user");
  requireAdminElement("button", "#logout-admin").disabled = view.phase === "signing_out";
  current.textContent = active ? (user.display_name || user.username) + " · " + user.role : "";
  requireAdminElement("p", "#account-profile").textContent = active && view.expiresAt !== null ? user.username + " · " + user.id
    + " · login expires " + new Date(view.expiresAt * 1000).toLocaleString() : "";
  const route = currentAdminRoute();
  if (!active) settingsSection = "controller";
  if (settingsSection === "people" && view.user?.role !== "owner") settingsSection = "account";
  requireAdminElement("nav", "#account-settings-tabs").hidden = route !== "settings" || (!active && !legacy);
  requireAdminElement("button", "#settings-account-tab").hidden = !active;
  requireAdminElement("button", "#settings-people-tab").hidden = view.user?.role !== "owner";
  for (const button of adminHtmlElements("[data-settings-tab]")) {
    const selected = button.dataset.settingsTab === settingsSection;
    button.setAttribute("aria-selected", String(selected)); button.tabIndex = selected ? 0 : -1;
  }
  requireAdminElement("article", "#personal-account-panel").hidden = !active || route !== "settings" || settingsSection !== "account";
  requireAdminElement("article", "#owner-accounts-panel").hidden = view.user?.role !== "owner" || route !== "settings" || settingsSection !== "people";
  requireAdminElement("section", "#controller-settings-panel").hidden = route !== "settings" || settingsSection !== "controller";
  const managesController = canManageController(view);
  requireAdminElement("article", ".token-panel").hidden = route !== "settings" || !managesController;
  requireAdminElement("p", "#controller-access-note").hidden = managesController;
  for (const control of adminControls("#staged-trust-bundle-form input, #staged-trust-bundle-form textarea, #staged-trust-bundle-form button")) control.disabled = !managesController;
  const executesJobs = canExecuteJobs(view);
  requireAdminElement("p", "#job-permission-note").hidden = executesJobs || !["run", "runbooks", "remediations"].includes(route);
  for (const control of adminControls("#run-command-form input, #run-command-form select, #run-command-form textarea, #run-command-form button, #runbook-form input, #runbook-form select, #runbook-form textarea, #runbook-form button, #remediation-form input, #remediation-form textarea, #remediation-form button, #expire-approvals")) control.disabled = !executesJobs;
  requireAdminElement("form", "#edit-admin-user-form").hidden = !selectedAccountId;
  const rows = view.users.map(user => '<button type="button" class="account-row account-secondary" data-user-id="' + escapeHtml(user.id) + '"><span><strong>'
    + escapeHtml(user.display_name || user.username) + '</strong><small>' + escapeHtml(user.username) + '</small></span><span>'
    + escapeHtml(user.role) + ' · ' + escapeHtml(user.status) + '</span></button>').join("") || '<p class="muted">No accounts on this page.</p>';
  if (rows !== accountRows) { accountRows = rows; requireAdminElement("div", "#admin-users-list").innerHTML = rows; }
  const tokens = view.tokens.map(token => '<div class="account-row"><span><strong>' + escapeHtml(token.label || "Unlabeled token") + '</strong><small>'
    + escapeHtml(token.id) + ' · expires ' + escapeHtml(new Date(token.expires_at * 1000).toLocaleString()) + '</small></span><span>'
    + (token.active ? 'Active <button type="button" class="account-secondary" data-personal-token-id="' + escapeHtml(token.id) + '">Revoke token</button>' : "Inactive") + '</span></div>').join("") || '<p class="muted">No personal tokens on this page. Create one to connect the CLI.</p>';
  if (tokens !== tokenRows) { tokenRows = tokens; requireAdminElement("div", "#personal-tokens-list").innerHTML = tokens; }
  requireAdminElement("button", "#next-admin-users").disabled = view.busy || !view.userCursor;
  requireAdminElement("button", "#next-personal-tokens").disabled = view.busy || !view.tokenCursor;
  for (const button of adminElements("button", "#personal-login button[type=submit], #personal-account-panel button, #owner-accounts-panel button")) {
    if (!["next-admin-users", "next-personal-tokens"].includes(button.id)) button.disabled = view.busy;
  }
  setStatus(view.error?.message || view.message, view.error ? "error" : "");
  for (const submission of Object.values(directSubmissions)) submission.setContext(adminViewContext());
  jobObservation?.setContext(adminViewContext()); void catalogPanel?.setContext(adminViewContext());
  syncStorageContext();
}
async function refreshAccountMetadata() {
  if (adminAccounts.getSnapshot().user?.role === "owner") await adminAccounts.loadUsers();
  if (adminAccounts.getSnapshot().user) await adminAccounts.loadTokens();
}
async function restoreAdminSession() {
  await adminAccounts.start();
  if (adminAccounts.getSnapshot().user) {
    await refreshAuthenticatedViews();
  }
}

/** Account metadata publishes its own status; preserve a failed Controller read after those bounded updates. */
async function refreshAuthenticatedViews() {
  const generation=api.getAuthGeneration();
  let failed=false;
  /** @type {unknown} */ let failure;
  try { await refreshAll(); } catch(error) { failed=true; failure=error; }
  if (adminAccounts.getSnapshot().user && currentAdminRoute() === "settings") await refreshAccountMetadata();
  if (failed && generation === api.getAuthGeneration()) showUiError(failure);
}
function wireAccountForms() {
  /** @param {HTMLElement|null} button */
  const activateTab = button => {
    if (!button || button.hidden) return;
    const section = button.dataset.settingsTab;
    if (!section) return;
    settingsSection = section;
    onAccountState(adminAccounts.getSnapshot());
    button.focus({preventScroll:true});
  };
  requireAdminElement("nav", "#account-settings-tabs").addEventListener("click", event => activateTab(adminClosest(event,"[data-settings-tab]")));
  requireAdminElement("nav", "#account-settings-tabs").addEventListener("keydown", event => {
    const buttons = [...adminHtmlElements("[data-settings-tab]")].filter(button => !button.hidden);
    const target = adminEventElement(event);
    if (!isAdminHtml(target)) return;
    const index = buttons.indexOf(target); if (index < 0) return;
    const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1
      : event.key === "ArrowRight" ? (index + 1) % buttons.length : event.key === "ArrowLeft" ? (index + buttons.length - 1) % buttons.length : -1;
    if (next >= 0) { event.preventDefault(); activateTab(buttons[next]); }
  });
  /** @param {string} id @param {(body:Record<string,string>)=>unknown} effect */
  const bind = (id, effect) => {
    const form = requireAdminElement("form", "#" + id);
    form.addEventListener("submit", event => {
      event.preventDefault();
      form.removeAttribute("aria-describedby");
      for (const input of adminControls("input, select", form)) input.removeAttribute("aria-invalid");
      if (["personal-token-form", "create-admin-user-form"].includes(id)) onceReturnFocus = event.submitter;
      const entries = new FormData(form);
      for (const input of adminElements("input", "input[type=\"password\"]", form)) input.value = "";
      /** @type {[string,string][]} */ const pairs=[];
      for (const [key,value] of entries) {
        if (typeof value !== "string") { setStatus("Account forms require text fields.", "error"); return; }
        pairs.push([key,value]);
      }
      const body = Object.fromEntries(pairs);
      let action;
      try { action = effect(body); } catch (error) { showUiError(error); return; }
      const generation = api.getAuthGeneration();
      void Promise.resolve(action).then(() => {
        if (generation !== api.getAuthGeneration()) return;
        const failure = adminAccounts.getSnapshot().error;
        if (failure && ["invalid", "authentication"].includes(failure.kind)) {
          form.setAttribute("aria-describedby", "account-error");
          for (const input of adminControls("input, select", form)) input.setAttribute("aria-invalid", "true");
        }
      }).catch(showUiError);
    });
    form.addEventListener("input", event => { adminEventElement(event)?.removeAttribute("aria-invalid"); });
  };
  bind("personal-login-form", async body => {
    if (await adminAccounts.login(body.username, body.password)) {
      await refreshAuthenticatedViews();
    }
  });
  bind("password-setup-form", async body => {
    if (await adminAccounts.completeSetup(body.code, body.new_password)) {
      requireAdminElement("form", "#password-setup-form").hidden = true;
      requireAdminElement("form", "#personal-login-form").hidden = false;
      requireAdminElement("input", "#login-username").focus();
    }
  });
  bind("own-password-form", body => adminAccounts.changePassword({current_password:body.current_password,new_password:body.new_password}));
  bind("personal-token-form", async body => {
    const input={current_password:body.current_password,...(body.label?{label:body.label}:{})};
    if (await adminAccounts.createToken(input)) await adminAccounts.loadTokens();
  });
  bind("create-admin-user-form", async body => {
    const input={username:body.username,display_name:body.display_name,role:accountFormRole(body.role),current_password:body.current_password};
    if (await adminAccounts.createUser(input)) await adminAccounts.loadUsers();
  });
  bind("edit-admin-user-form", async body => {
    const input={display_name:body.display_name,role:accountFormRole(body.role),current_password:body.current_password};
    if (selectedAccountId && await adminAccounts.changeUser(selectedAccountId, input) && adminAccounts.getSnapshot().user) await adminAccounts.loadUsers();
  });
  requireAdminElement("button", "#logout-admin").addEventListener("click", () => { void adminAccounts.logout(); });
  requireAdminElement("button", "#refresh-controller").addEventListener("click", () => { void refreshAll().catch(showUiError); });
  requireAdminElement("button", "#open-password-setup").addEventListener("click", () => {
    requireAdminElement("form", "#personal-login-form").hidden = true;
    requireAdminElement("form", "#password-setup-form").hidden = false; requireAdminElement("input", "#setup-code").focus();
  });
  requireAdminElement("button", "#close-password-setup").addEventListener("click", () => {
    requireAdminElement("form", "#password-setup-form").hidden = true; requireAdminElement("form", "#personal-login-form").hidden = false;
    requireAdminElement("input", "#setup-code").value = ""; requireAdminElement("input", "#setup-password").value = "";
    requireAdminElement("input", "#login-username").focus();
  });
  requireAdminElement("button", "#dismiss-once-secret").addEventListener("click", () => clearOnceSecret(true));
  requireAdminElement("section", "#once-secret-panel").addEventListener("keydown", event => {
    if (event.key === "Escape") { event.preventDefault(); clearOnceSecret(true); }
  });
  requireAdminElement("button", "#reveal-once-secret").addEventListener("click", () => {
    const input = requireAdminElement("input", "#once-secret"), reveal = input.type === "password";
    input.type = reveal ? "text" : "password";
    requireAdminElement("button", "#reveal-once-secret").setAttribute("aria-pressed", String(reveal));
    requireAdminElement("button", "#reveal-once-secret").textContent = reveal ? "Hide value" : "Show value";
  });
  requireAdminElement("button", "#copy-once-secret").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(requireAdminElement("input", "#once-secret").value); requireAdminElement("p", "#once-secret-feedback").textContent = "Copied. Store it safely, then clear this value."; }
    catch { requireAdminElement("p", "#once-secret-feedback").textContent = "Copy was unavailable. Show the value and copy it manually."; }
  });
  for (const [id,effect] of Object.entries({
    "refresh-admin-users":()=>adminAccounts.loadUsers(), "first-admin-users":()=>adminAccounts.loadUsers(),
    "next-admin-users":()=>adminAccounts.loadUsers({after:adminAccounts.getSnapshot().userCursor}),
    "refresh-personal-tokens":()=>adminAccounts.loadTokens(), "first-personal-tokens":()=>adminAccounts.loadTokens(),
    "next-personal-tokens":()=>adminAccounts.loadTokens({after:adminAccounts.getSnapshot().tokenCursor}),
  })) requireAdminElement("button", "#"+id).addEventListener("click",()=>{void effect();});
  requireAdminElement("div", "#admin-users-list").addEventListener("click",event=>{
    const button=adminClosest(event,"[data-user-id]");
    const user=adminAccounts.getSnapshot().users.find(value=>value.id===button?.dataset.userId);if(!user)return;
    selectedAccountId=user.id;
    requireAdminElement("form", "#edit-admin-user-form").hidden=false;
    requireAdminElement("p", "#selected-admin-user").textContent=user.username+" · "+user.id+" · "+user.status;
    requireAdminElement("input", "#edit-admin-name").value=user.display_name;
    requireAdminElement("select", "#edit-admin-role").value=user.role;
    requireAdminElement("input", "#edit-admin-password").value="";
    requireAdminElement("input", "#edit-admin-name").focus({preventScroll:true});
  });
  for(const [id,method] of /** @type {const} */ ([["reset-admin-password","resetUser"],["disable-admin-user","changeUser"]])) {
    requireAdminElement("button", "#"+id).addEventListener("click",async()=>{
      if (method === "resetUser") onceReturnFocus = requireAdminElement("button", "#"+id);
      const password=requireAdminElement("input", "#edit-admin-password");
      if(!password.reportValidity()||!selectedAccountId)return;
      const value=password.value;password.value="";
      if(!globalThis.confirm((method==="resetUser"?"Reset the password for ":"Disable ")+selectedAccountId+"? Existing logins and personal tokens will be revoked. Running Agent jobs continue."))return;
      const input=method==="resetUser"?{current_password:value}:{current_password:value,disable:true};
      if(await adminAccounts[method](selectedAccountId,input)&&adminAccounts.getSnapshot().user)await adminAccounts.loadUsers();
    });
  }
  requireAdminElement("div", "#personal-tokens-list").addEventListener("click",async event=>{
    const button=adminClosest(event,"[data-personal-token-id]");if(!button)return;
    const tokenId=button.dataset.personalTokenId;if(!tokenId)return;
    if(!globalThis.confirm("Revoke this personal token? CLI/API requests using it will stop. Running Agent jobs continue."))return;
    if(await adminAccounts.revokeToken(tokenId))await adminAccounts.loadTokens();
  });
}

/** @param {string} value @returns {import('./types/api.js').AdminRole} */
function accountFormRole(value) {
  if (value === "owner" || value === "admin" || value === "operator" || value === "viewer") return value;
  throw new Error("Choose a supported account role.");
}

function adminViewContext(route = currentAdminRoute()) {
  return { route, authenticated: Boolean(state.token || adminAccounts.getSnapshot().user), authGeneration: api.getAuthGeneration() };
}

/** @param {string} token */
function setAdminToken(token) {
  if (state.token !== token) {
    const input = requireAdminElement("input", "#admin-token");
    const enteredValue = input.value;
    api.setAuthentication({ mode: token ? "legacy" : "anonymous" });
    clearProtectedAccountView();
    lastAccountGeneration = api.getAuthGeneration();
    state.token = token;
    input.value = enteredValue;
  }
  for (const submission of Object.values(directSubmissions)) submission.setContext(adminViewContext());
  jobObservation?.setContext(adminViewContext());
  void catalogPanel?.setContext(adminViewContext());
  syncStorageContext();
}

function syncAdminTokenFromInput({ requireToken = false } = {}) {
  if (adminAccounts.getSnapshot().user) return "";
  const token = readAdminTokenInput();
  if (token) {
    setAdminToken(token);
  }
  if (requireToken && !state.token && !adminAccounts.getSnapshot().user) {
    throw new Error("Admin token is required. Paste the token from controller init, then retry.");
  }
  return state.token;
}

function renderAgentList() {
  const filter = requireAdminElement("input", "#agent-filter");
  const query = filter.value.toLowerCase();
  const agents = state.agents;
  const matches = query
    ? agents.filter(agent => agent.name?.toLowerCase().includes(query) || agent.id.toLowerCase().includes(query))
    : agents;
  const noMatch = agents.length > 0 && matches.length === 0;
  requireAdminElement("div", "#agents-list").innerHTML = noMatch ? "" : renderAgents(matches, state.selectedAgentId);
  const status = requireAdminElement("p", "#agent-filter-status");
  status.textContent = noMatch ? "No Agents match the search." :
    query && agents.length > 0 ? `${matches.length} of ${agents.length} Agents` : "";
}

async function loadAgents() {
  const inventoryVersion = agentInventoryVersion;
  const agents = await api.listAgents();
  if (inventoryVersion !== agentInventoryVersion) return;
  state.agents = parseViewArray(agents,isAgentView,"Agent");
  syncDirectAgents();
  const selected = state.agents.some((agent) => agent.id === state.selectedAgentId)
    ? state.selectedAgentId
    : state.agents[0]?.id || "";
  if (selected !== state.selectedAgentId) clearAgentPanels(selected);
  state.selectedAgentId = selected;
  requireAdminElement("span", "#agent-count").textContent = `${state.agents.length} known`;
  requireAdminElement("input", "#agent-filter").disabled = false;
  renderAgentList();
  syncAgentActions();
  if (selected) {
    await refreshSelectedAgent();
  }
}

async function loadSigningRotationStatus() {
  const status = parseOptionalView(await api.getControllerSigningRotationStatus(),isViewRecord,"Signing status");
  const element = findAdminElement("div", "#signing-rotation-status");
  if (element) {
    element.innerHTML = renderControllerSigningRotationStatus(status);
  }
  return status;
}

/** @param {Event} event */
function handleAgentsListClick(event) {
  const button = adminClosest(event,"[data-agent-id]");
  if (!button?.dataset?.agentId) {
    return;
  }
  if (state.selectedAgentId !== button.dataset.agentId) clearAgentPanels(button.dataset.agentId);
  state.selectedAgentId = button.dataset.agentId;
  const list = requireAdminElement("div", "#agents-list");
  for (const row of adminElements("button", "[data-agent-id]", list)) {
    row.classList.toggle("selected", row === button);
  }
  syncAgentActions();
  refreshSelectedAgent().catch(showUiError);
}

function selectedAgent() {
  return state.agents.find((agent) => agent.id === state.selectedAgentId) || null;
}

function syncAgentActions() {
  const refreshButton = findAdminElement("button", "#refresh-telemetry");
  const assignButton = findAdminElement("button", "#assign-policy");
  const scheduleButton = findAdminElement("button", "#schedule-policy");
  const agent = selectedAgent();
  const allowed = canManageController(adminAccounts.getSnapshot());
  const target = findAdminElement("p", "#policy-target");
  if (target) {
    const selection = agent ? "Agent " + agent.id : "Select a target in Agents";
    const policy = state.selectedPolicyId ? "Policy " + state.selectedPolicyId : "Select a policy";
    const note = !allowed ? "Read only. An owner or admin can change policies."
      : agent?.revoked ? "Agent key revoked." : "Change target in Agents.";
    target.textContent = selection + " · " + policy + " · " + note;
  }
  for (const control of adminControls("#policy-form textarea, #policy-form button, #policy-schedule-interval")) control.disabled = !allowed;
  const disabled = !allowed || !agent || agent.revoked === true || !state.selectedPolicyId;
  if (refreshButton) refreshButton.disabled = !agent;
  if (assignButton) assignButton.disabled = disabled;
  if (scheduleButton) scheduleButton.disabled = disabled;
  const detail = findAdminElement("div", "#agent-detail");
  if (detail) {
    const account = adminAccounts.getSnapshot();
    detail.innerHTML = renderAgentDetail(agent, canExecuteJobs(account), canManageController(account), pendingAgentRevocation !== null);
  }
}

function clearAgentPanels(agentId = "") {
  for (const id of ["facts-chart", "facts-panel", "metrics-chart", "metrics-panel", "disk-inventory",
    "drift-panel", "drift-history", "agent-logs", "agent-policies"]) {
    const panel = document.getElementById(id);
    if (panel) panel.textContent = agentId ? `Loading ${agentId}…` : "Select an agent.";
  }
}

async function refreshSelectedAgent() {
  syncStorageContext();
  void agentStorageReader?.refresh();
  const agentId = state.selectedAgentId;
  if (!agentId) {
    return;
  }
  const owner={};
  agentDetailOwner=owner;
  const authGeneration=api.getAuthGeneration();
  const [facts, metrics, drift, metricsHistory, driftHistory, logs, agentPolicies] = await Promise.all([
    readOptionalAgentData("facts", async () => parseOptionalView(await api.getLatestFacts(agentId),isSnapshotView,"Facts")),
    readOptionalAgentData("metrics", async () => parseOptionalView(await api.getLatestMetrics(agentId),isSnapshotView,"Metrics")),
    readOptionalAgentData("drift", async () => parseOptionalView(await api.getLatestDrift(agentId),isDriftView,"Drift")),
    readOptionalAgentData("metrics history", async () => parseViewPage(await api.listMetrics(agentId, { limit: TELEMETRY_PAGE_LIMIT }),isSnapshotView,"Metrics history")),
    readOptionalAgentData("drift history", async () => parseViewPage(await api.listDrift(agentId, { limit: DETAIL_PAGE_LIMIT }),isDriftView,"Drift history")),
    readOptionalAgentData("agent logs", async () => parseViewPage(await api.listAgentLogs(agentId, { limit: DETAIL_PAGE_LIMIT }),isAgentLogView,"Agent logs")),
    readOptionalAgentData("agent policies", async () => parseViewArray(await api.listAgentPolicies(agentId),isPolicyAssignmentView,"Agent policies")),
  ]);
  if (agentDetailOwner !== owner || state.selectedAgentId !== agentId || api.getAuthGeneration() !== authGeneration) return;
  requireAdminElement("pre", "#facts-panel").textContent = renderSnapshot(
    facts.value,
    facts.error || "No facts snapshot.",
  );
  requireAdminElement("pre", "#metrics-panel").textContent = renderSnapshot(
    metrics.value,
    metrics.error || "No metrics snapshot.",
  );
  requireAdminElement("div", "#facts-chart").innerHTML = facts.error
    ? `<div class="empty">${escapeHtml(facts.error)}</div>`
    : renderFactsInventory(facts.value, "No facts snapshot.");
  requireAdminElement("div", "#disk-inventory").innerHTML = facts.error
    ? `<div class="empty">${escapeHtml(facts.error)}</div>`
    : renderDiskInventory(facts.value, "No disk inventory.");
  requireAdminElement("div", "#metrics-chart").innerHTML = metricsHistory.error
    ? `<div class="empty">${escapeHtml(metricsHistory.error)}</div>`
    : renderTelemetryCharts(
        snapshotItems(metricsHistory.value),
        METRICS_CHARTS,
        "No metrics snapshots in the selected window.",
        state.metricsWindowMs,
      );
  requireAdminElement("div", "#drift-panel").innerHTML = drift.error
    ? `<div class="empty">${escapeHtml(drift.error)}</div>`
    : renderDrift(drift.value);
  requireAdminElement("div", "#drift-history").innerHTML = driftHistory.error
    ? `<div class="empty">${escapeHtml(driftHistory.error)}</div>`
    : renderDriftHistory(driftHistory.value);
  requireAdminElement("div", "#agent-logs").innerHTML = logs.error
    ? `<div class="empty">${escapeHtml(logs.error)}</div>`
    : renderAgentLogs(logs.value);
  requireAdminElement("div", "#agent-policies").innerHTML = agentPolicies.error
    ? `<div class="empty">${escapeHtml(agentPolicies.error)}</div>`
    : renderAgentPolicies(agentPolicies.value, agentId);
}

/** @template T @param {import('./types/admin-view.js').MetadataPage<T>|null|undefined} page @returns {readonly T[]} */
function snapshotItems(page) {
  return isArrayView(page?.items) ? page.items : [];
}

/** @template T @param {string} label @param {()=>Promise<T>} load */
async function readOptionalAgentData(label, load) {
  try {
    return { value: await load(), error: "" };
  } catch (error) {
    return {
      value: null,
      error: `Could not load ${label}. Refresh or check controller logs.`,
    };
  }
}

async function refreshAll() {
  syncStorageContext();
  await Promise.all([refreshDashboardData(),controllerStorageReader?.refresh(),agentStorageReader?.refresh()]);
}

async function refreshDashboardData() {
  if (!state.token && !adminAccounts.getSnapshot().user) {
    setStatus("Admin token is required.", "error");
    return;
  }
  setStatus("Loading controller data...");
  const generation = api.getAuthGeneration();
  await loadAgents();
  await loadCatalogSources();
  if (api.getAuthGeneration() !== generation) return;
  const [jobs, enrollmentTokens, approvals, policies, remediations, signingStatus] = await Promise.all([
    api.listJobs(),
    ["operator", "viewer"].some(role=>role===adminAccounts.getSnapshot().user?.role) ? Promise.resolve([]) : api.listEnrollmentTokens(),
    api.listApprovals("pending"),
    api.listPolicies(),
    api.listRemediations({ limit: DETAIL_PAGE_LIMIT }),
    api.getControllerSigningRotationStatus(),
  ]);
  if (api.getAuthGeneration() !== generation) return;
  loadedJobs = parseViewArray(jobs,isJobView,"Job");
  renderJobHistory();
  requireAdminElement("div", "#approvals-list").innerHTML = renderApprovals(parseViewArray(approvals,isApprovalView,"Approval"), loadedJobs);
  wireApprovalButtons();
  state.remediations = parseViewArray(remediations,isRemediationView,"Remediation");
  renderRemediationList();
  state.policies = parseViewArray(policies,isPolicyView,"Policy");
  if (state.selectedPolicyId && !state.policies.some((policy) => policy.id === state.selectedPolicyId)) {
    state.selectedPolicyId = "";
  }
  if (!state.selectedPolicyId) {
    state.selectedPolicyId = state.policies[0]?.id || "";
  }
  renderPolicyList();
  requireAdminElement("div", "#enrollment-tokens-list").innerHTML = renderEnrollmentTokens(parseViewArray(enrollmentTokens,isEnrollmentView,"Enrollment"));
  adminElements("button", "[data-revoke-token-id]").forEach((button) => {
    button.addEventListener("click", () => {
      revokeEnrollmentToken(button.dataset.revokeTokenId).catch(showUiError);
    });
  });
  await loadAuditPage();
  if (generation !== api.getAuthGeneration()) return;
  requireAdminElement("div", "#signing-rotation-status").innerHTML =
    renderControllerSigningRotationStatus(parseOptionalView(signingStatus,isViewRecord,"Signing status"));
  const overview = findAdminElement("div", "#overview-summary");
  if (overview) {
    overview.classList.remove("empty");
    overview.innerHTML = renderOverviewSummary({
      agents: state.agents,
      jobs,
      approvals,
      remediations: state.remediations,
    });
  }
  setStatus("Loaded latest controller data.", "ok");
}

/** Composes explicit catalog review/submission with DOM controls and the shared Job result callback.
 * @param {import('./types/admin-dom.js').CatalogJobPanelOptions} options
 */
export function createCatalogJobPanel({ apiClient, elements, clock = globalThis, makeJobId, onCreated = () => {} }) {
  let route = "", authenticated = false, authGeneration = 0, disposed = false;
  /** @type {import('./types/admin-dom.js').CatalogJobSelection|null} */ let selected=null;
  /** @type {[import('./types/admin-dom.js').PanelEvents,string,EventListener][]} */
  const listeners = [];
  const owner = createCatalogJobSubmission({ api: apiClient, clock, makeJobId, onCreated, onChange: render });
  /** @param {import('./types/admin-dom.js').PanelText} element @param {string} value */
  const setText = (element, value) => { if (element.textContent !== value) element.textContent = value; };
  /** @param {Readonly<import('./types/catalog.js').CatalogJobSnapshot>} view */
  function render(view) {
    const focused = elements.review.ownerDocument?.activeElement;
    elements.panel.hidden = route !== "runbooks";
    setText(elements.status, !view.active ? "Open Runbooks and authenticate to prepare a catalog Job."
      : !view.eligible && !view.jobId ? "Choose a Runbook in the active, ready revision. Re-select after an active revision change."
      : view.message);
    const reference = view.submittedReference || view.reference;
    setText(elements.reference, reference
      ? `${view.submittedReference ? `Submitted Job: ${view.jobId}\n` : ""}Source: ${reference.source_id}\nCommit: ${reference.commit}\nPath: ${reference.path}\nSHA256: ${reference.checksum}`
      : "No executable catalog selection.");
    setText(elements.body, view.body);
    const previewHtml = view.preview
      ? `<p>${view.preview.ids.length} selected · ${view.preview.offline} offline · ${view.preview.disabled} disabled</p>`
        + view.preview.agents.map(agent => `<div class="catalog-job-target"><span><strong>${escapeHtml(agent.name)}</strong><small>${escapeHtml(agent.id)}</small></span><span>${escapeHtml(agent.status)} · ${agent.selected ? "Selected" : "Excluded"}</span></div>`).join("")
      : view.submittedTargetIds ? `<p>Submitted target snapshot (${view.submittedTargetIds.length}):</p><p>${view.submittedTargetIds.map(escapeHtml).join(", ")}</p>`
      : '<p class="muted">Review targets to see the exact Agent IDs this Job will use.</p>';
    if (elements.preview.innerHTML !== previewHtml) elements.preview.innerHTML = previewHtml;
    elements.confirm.checked = view.confirmed;
    elements.confirm.disabled = view.phase !== "prepared" || view.busy;
    /** @type {readonly (readonly [import('./types/admin-dom.js').PanelButton&import('./types/admin-dom.js').PanelAttributes,boolean,boolean])[]} */
    const controls = [[elements.review, view.canPreview, view.phase === "reading"],
      [elements.submit, view.canSubmit, view.phase === "submitting"],
      [elements.check, view.canReconcile, view.phase === "checking"],
      [elements.retry, view.canRetry, view.phase === "submitting"]];
    for (const [button, enabled, inFlight] of controls) {
      button.disabled = !(enabled || (view.active && inFlight && focused === button));
      button.setAttribute("aria-disabled", String(!enabled));
    }
    elements.reset.disabled = !view.canReset;
    elements.check.hidden = !view.jobId || view.phase === "created";
    elements.retry.hidden = view.phase !== "missing" && !(view.phase === "submitting" && focused === elements.retry);
    elements.reset.hidden = !view.jobId && view.phase !== "error";
    elements.review.textContent = view.phase === "reading" ? "Reviewing..." : "Review document and targets";
    elements.submit.textContent = view.phase === "submitting" ? "Submitting..." : "Create catalog Job";
    elements.selector.disabled = !view.active || view.busy;
    elements.panel.setAttribute("aria-busy", String(view.busy));
    if (view.active && [elements.submit, elements.check, elements.retry].some(button=>button===focused)
        && (view.phase === "created" || view.phase === "error" || view.phase === "unknown")) {
      elements.status.focus({ preventScroll: true });
    }
  }
  /** @param {import('./types/admin-dom.js').PanelEvents} element @param {string} event @param {EventListener} handler */
  function bind(element, event, handler) { element.addEventListener(event, handler); listeners.push([element, event, handler]); }
  function context() {
    owner.setContext({ route, authenticated, authGeneration, selection: selected?.selectedSource && selected?.selectedRevision && selected?.selectedDocument
      ? { sourceId: selected.selectedSource.id, activeCommit: selected.selectedSource.active_commit,
        commit: selected.selectedRevision.commit, state: selected.selectedRevision.state,
        kind: selected.selectedDocument.kind, path: selected.selectedDocument.path, checksum: selected.selectedDocument.checksum,
        stale: selected.selectionStale } : null });
  }
  bind(elements.selector, "input", () => owner.setSelector(elements.selector.value));
  bind(elements.confirm, "change", () => owner.setConfirmed(elements.confirm.checked));
  bind(elements.review, "click", () => { void owner.preview(); });
  bind(elements.submit, "click", () => { void owner.submit(); });
  bind(elements.check, "click", () => { void owner.reconcile(); });
  bind(elements.retry, "click", () => { void owner.retry(); });
  bind(elements.reset, "click", () => owner.reset());
  render(owner.getSnapshot());
  return {
    /** @param {import('./types/catalog.js').CatalogContext} next */
    setContext(next) { if (disposed) return; route = next.route; authenticated = Boolean(next.authenticated); authGeneration = next.authGeneration ?? 0; context(); },
    /** @param {import('./types/admin-dom.js').CatalogJobSelection} snapshot */
    setSelection(snapshot) { if (disposed) return; selected = snapshot; context(); },
    getSnapshot: owner.getSnapshot,
    dispose() { if (disposed) return; disposed = true; for (const [element, event, handler] of listeners) element.removeEventListener(event, handler); owner.dispose(); },
  };
}

/**
 * Connects body-free metadata pages to the existing Catalog lists. Selection only
 * changes local view state. Mutations remain explicit form/API effects outside
 * this panel; render never starts sync, activates a revision or creates a Job.
 * @param {import('./types/admin-dom.js').CatalogPanelOptions} options
 */
export function createCatalogPanel({ apiClient, elements, clock = globalThis, onJobCreated = () => {} }) {
  const levels = /** @type {const} */ (["sources", "revisions", "documents"]);
  const keys = { sources: "catalogSourceId", revisions: "catalogCommit", documents: "catalogPath" };
  const selectors = { sources: "[data-catalog-source-id]", revisions: "[data-catalog-commit]", documents: "[data-catalog-path]" };
  const emptyMessages = { sources: "No catalog sources registered.", revisions: "No synced revisions for this source.", documents: "No validated documents in this revision." };
  /** @type {[import('./types/admin-dom.js').PanelEvents,EventListener][]} */
  const listeners = [];
  const renderedMarkup = new Map();
  let disposed = false;
  const explorer = createCatalogExplorer({ api: apiClient, clock, onChange: render });
  const actionPanel = elements.actions ? createCatalogActionPanel({ apiClient:requireCatalogActionApi(apiClient), clock, elements: elements.actions,
    onCommitted: action => { if (action === "register") void explorer.load("sources"); } }) : null;
  const jobPanel = elements.execution ? createCatalogJobPanel({ apiClient:requireCatalogJobApi(apiClient), clock, elements: elements.execution, onCreated: onJobCreated }) : null;

  /** @param {Readonly<import('./types/catalog.js').CatalogFailure>} error */
  function guidance(error) {
    return error.kind === "authentication" ? "Authenticate again with an admin token."
      : error.kind === "forbidden" ? "Permission denied. Check your catalog access."
      : error.kind === "not_found" ? "Catalog read endpoint not found. Check the Controller version."
      : error.kind === "invalid_response" ? "Catalog metadata could not be verified. Refresh before continuing."
      : error.kind === "timeout" ? "Catalog read timed out. Retry when the Controller is reachable."
      : "Catalog read failed. Retry or check the Controller connection.";
  }
  /** @param {import('./types/admin-dom.js').PanelText} element @param {string} value */
  function writeText(element, value) { if (element.textContent !== value) element.textContent = value; }
  /** @param {Readonly<import('./types/catalog.js').CatalogSnapshot>} snapshot */
  function render(snapshot) {
    for (const level of levels) {
      const view = elements[level], page = snapshot[level], focused = view.list.ownerDocument?.activeElement;
      const enabled = snapshot.active && (level === "sources" || Boolean(snapshot.selectedSource))
        && (level !== "documents" || Boolean(snapshot.selectedRevision));
      const busy = page.phase === "loading";
      const html = !snapshot.active ? '<div class="empty">Open Runbooks or Policies and authenticate to browse catalog metadata.</div>'
        : level === "sources" ? renderCatalogSources(snapshot.sources.items)
        : level === "revisions" ? renderCatalogRevisions(snapshot.revisions.items, "", snapshot.selectedSource?.active_commit || "")
        : renderCatalogDocuments(snapshot.documents.items);
      // Reading innerHTML back would include our dynamic aria-pressed/class updates.
      if (renderedMarkup.get(level) !== html) { view.list.innerHTML = html; renderedMarkup.set(level, html); }
      // Selection is a DOM attribute update, preserving the focused row's identity.
      const selectedKey = level === "sources" ? snapshot.selectedSource?.id
        : level === "revisions" ? snapshot.selectedRevision?.commit : snapshot.selectedDocument?.path;
      for (const value of view.list.querySelectorAll(selectors[level])) {
        const row=parseViewValue(value,isPanelRow,"Catalog row");
        const selected = row.dataset[keys[level]] === selectedKey;
        row.classList.toggle("selected", selected); row.setAttribute("aria-pressed", String(selected));
      }
      const message = !snapshot.active ? "Catalog reads are inactive."
        : !enabled ? level === "documents" ? "Choose a revision to read document metadata." : "Choose a source to read revisions."
        : page.error ? `${guidance(page.error)} The last loaded page is unchanged.`
        : busy ? "Loading catalog metadata..."
        : page.phase === "ready" ? `Page ${page.pageNumber}. ${page.items.length ? `${page.items.length} item(s). ${page.hasNext ? "More pages available." : "End of the current list."}` : emptyMessages[level]}`
        : "Choose a catalog item to continue.";
      writeText(view.status, message);
      const conditions = { first: enabled, next: enabled && page.phase === "ready" && page.hasNext, retry: enabled && Boolean(page.error) };
      for (const action of /** @type {const} */ (["first", "next", "retry"])) {
        const button = view[action];
        button.disabled = busy ? focused !== button : !conditions[action];
        writeText(button, busy && focused === button ? "Loading page..." : action === "first" ? "First page" : action === "next" ? "Next page" : "Retry");
      }
      if (focused === view.next && view.next.disabled) view.list.focus({ preventScroll: true });
    }
    writeText(elements.selection, snapshot.selectedSource
      ? `Source: ${snapshot.selectedSource.id} · Revision: ${snapshot.selectedRevision?.commit || "Not selected"} · Document: ${snapshot.selectedDocument?.path || "Not selected"}${snapshot.selectionStale ? ". The active revision changed. Review and reselect before execution." : ""}`
      : "No catalog selection. Choose a source, revision, then document.");
    actionPanel?.setSelection(snapshot);
    jobPanel?.setSelection(snapshot);
  }
  /** @param {import('./types/admin-dom.js').PanelEvents} element @param {EventListener} handler */
  function bind(element, handler) { element.addEventListener("click", handler); listeners.push([element, handler]); }
  for (const level of levels) {
    const view = elements[level];
    bind(view.list, event => {
      const row = delegatedPanelRow(event,selectors[level]);
      if (!row || !view.list.contains(row)) return;
      const value = row.dataset[keys[level]];
      if (value === undefined) return;
      if (level === "sources") void explorer.selectSource(value);
      else if (level === "revisions") void explorer.selectRevision(value);
      else explorer.selectDocument(value);
    });
    for (const action of /** @type {const} */ (["first", "next", "retry"])) bind(view[action], () => {
      if (!disposed && explorer.getSnapshot()[level].phase !== "loading") void explorer.load(level, { next: action === "next", retry: action === "retry" });
    });
  }
  render(explorer.getSnapshot());
  return {
    /** @param {import('./types/catalog.js').CatalogContext} next */
    setContext: next => { actionPanel?.setContext(next); jobPanel?.setContext(next); return explorer.setContext(next); },
    refreshSources: () => explorer.load("sources"),
    getSnapshot: () => explorer.getSnapshot(),
    dispose() {
      disposed = true;
      actionPanel?.dispose();
      jobPanel?.dispose();
      for (const [element, handler] of listeners) element.removeEventListener("click", handler);
      explorer.dispose(); render(explorer.getSnapshot());
    },
  };
}

/** @param {readonly import('./types/catalog.js').CatalogSource[]} sources @param {string} [selectedSourceId] */
export function renderCatalogSources(sources, selectedSourceId = "") {
  if (!isArrayView(sources) || sources.length === 0) {
    return '<div class="empty">No catalog sources registered.</div>';
  }
  return sources
    .map((source) => {
      const selected = source.id === selectedSourceId ? " selected" : "";
      const active = source.active_commit
        ? `<span class="status-pill active">active ${escapeHtml(source.active_commit.slice(0, 12))}</span>`
        : '<span class="status-pill">no active revision</span>';
      return `<button class="catalog-row${selected}" type="button" data-catalog-source-id="${escapeHtml(source.id)}"><span><strong>${escapeHtml(source.id)}</strong><small>${escapeHtml(source.reference)}</small></span>${active}</button>`;
    })
    .join("");
}

/** @param {readonly import('./types/catalog.js').CatalogRevision[]} revisions @param {string} [selectedCommit] @param {string} [activeCommit] */
export function renderCatalogRevisions(revisions, selectedCommit = "", activeCommit = "") {
  if (!isArrayView(revisions) || revisions.length === 0) {
    return '<div class="empty">No synced revisions for this source.</div>';
  }
  return revisions
    .map((revision) => {
      const selected = revision.commit === selectedCommit ? " selected" : "";
      const active = revision.commit === activeCommit ? '<span class="status-pill active">active</span>' : "";
      const failure = revision.failure ? `<small>${escapeHtml(revision.failure)}</small>` : "";
      return `<button class="catalog-row${selected}" type="button" data-catalog-commit="${escapeHtml(revision.commit)}"><span><strong>${escapeHtml(revision.commit.slice(0, 12))}…${escapeHtml(revision.commit.slice(-8))}</strong><small>${escapeHtml(revision.state)} · ${escapeHtml(revision.document_count)} documents</small>${failure}</span>${active}</button>`;
    })
    .join("");
}

/** @param {readonly import('./types/catalog.js').CatalogDocument[]} documents  */
export function renderCatalogDocuments(documents) {
  if (!isArrayView(documents) || documents.length === 0) {
    return '<div class="empty">No validated runbook or policy documents in this revision.</div>';
  }
  return documents
    .map(
      (document) =>
        `<button class="catalog-row catalog-document" type="button" data-catalog-path="${escapeHtml(document.path)}"><span class="status-pill">${escapeHtml(document.kind)}</span><span><strong>${escapeHtml(document.path)}</strong><small>checksum ${escapeHtml(document.checksum.slice(0, 12))}</small></span></button>`,
    )
    .join("");
}

/** Binds explicit Catalog commands and native activation confirmation to one owned view.
 * @param {import('./types/admin-dom.js').CatalogActionPanelOptions} options
 */
export function createCatalogActionPanel({ apiClient, elements, clock = globalThis, onCommitted = () => {} }) {
  /** @type {import('./types/catalog.js').CatalogContext} */ let context = { route: "", authenticated: false };
  /** @type {import('./types/catalog.js').ActivationSelectionInput|null} */ let selected=null;
  let selectionKey = "", disposed = false, contextKey = "";
  /** @type {'trigger'|'status'|null} */ let focusAfterConfirmation = null;
  /** @type {import('./types/admin-dom.js').PanelSubmitter|null} */ let confirmationTrigger = null;
  /** @type {[import('./types/admin-dom.js').PanelEvents,string,EventListener][]} */
  const listeners = [];
  const owner = createCatalogActions({ api: apiClient, clock, onCommitted, onChange: render });
  /** @param {Readonly<import('./types/catalog.js').CatalogActionSnapshot>} view */
  function render(view) {
    elements.status.textContent = view.message || (view.active
      ? "Start sync accepts a request. Check its operation to see the actual result."
      : "Open Runbooks or Policies and authenticate to manage the Catalog.");
    elements.status.dataset.tone = view.tone;
    elements.operation.textContent = view.operation
      ? `Source: ${view.operation.source_id} · Operation: ${view.operation.id} · State: ${view.operation.state}${view.operation.commit ? ` · Commit: ${view.operation.commit}` : ""}`
      : "No verified sync operation loaded.";
    const observing = ["reading", "waiting"].includes(view.observation);
    for (const button of elements.form.querySelectorAll('button[name="catalog-action"]')) {
      if (!isViewRecord(button) || typeof button.disabled !== "boolean") throw new Error("Unexpected Catalog action control.");
      button.disabled = !view.active || view.busy || Boolean(view.confirmation) || observing;
    }
    elements.check.disabled = !view.active || view.busy || Boolean(view.confirmation) || observing;
    elements.stop.disabled = !observing;
    elements.resume.disabled = !view.canResume || Boolean(view.confirmation);
    elements.confirm.disabled = view.busy || !view.confirmation;
    if (view.confirmation) {
      elements.details.textContent = `Source: ${view.confirmation.sourceId}\nReady commit: ${view.confirmation.commit}\nLast observed active commit: ${view.confirmation.activeCommit || "None"}\nActivate this exact revision? This does not execute a Job. Another administrator may change the active revision independently.`;
      if (!elements.dialog.open) elements.dialog.showModal();
    } else if (elements.dialog.open) elements.dialog.close();
    if (focusAfterConfirmation && !view.confirmation && !view.busy) {
      if (view.active) (focusAfterConfirmation === "trigger" ? confirmationTrigger : elements.status)?.focus?.({ preventScroll: true });
      focusAfterConfirmation = null;
    }
  }
  /** @param {import('./types/admin-dom.js').PanelEvents} element @param {string} type @param {EventListener} handler */
  function bind(element, type, handler) { element.addEventListener(type, handler); listeners.push([element, type, handler]); }
  function input() { return {sourceId:elements.fields.sourceId.value.trim(),operationId:elements.fields.operationId.value.trim(),url:elements.fields.url.value.trim(),reference:elements.fields.reference.value.trim(),commit:elements.fields.commit.value.trim()}; }
  bind(elements.form, "submit", event => {
    event.preventDefault();
    const submitter="submitter" in event && isPanelSubmitter(event.submitter) ? event.submitter : null;
    if (submitter?.value === "activate") confirmationTrigger = submitter;
    if (!disposed) void owner.submit(submitter?.value || "", input());
  });
  bind(elements.check, "click", () => { if (!disposed) void owner.resumeSync(input()); });
  bind(elements.stop, "click", () => owner.stopObservation());
  bind(elements.resume, "click", () => { if (!disposed) void owner.resumeSync(); });
  bind(elements.confirm, "click", () => { if (!disposed) { focusAfterConfirmation = "status"; void owner.confirmActivation(); } });
  const cancel = () => { focusAfterConfirmation = "trigger"; owner.cancelActivation(); };
  bind(elements.cancel, "click", cancel);
  bind(elements.dialog, "cancel", event => { event.preventDefault(); cancel(); });
  function updateContext() {
    const next = { ...context, selection: selected }, key = JSON.stringify(next);
    if (key !== contextKey) { contextKey = key; focusAfterConfirmation = null; }
    owner.setContext(next);
  }
  render(owner.getSnapshot());
  return {
    /** @param {import('./types/catalog.js').CatalogContext} next */
    setContext(next) { context = next; updateContext(); },
    /** @param {import('./types/admin-dom.js').CatalogPanelSelection} snapshot */
    setSelection(snapshot) {
      selected = snapshot.selectedSource ? { sourceId: snapshot.selectedSource.id,
        commit: snapshot.selectedRevision?.commit || null, state: snapshot.selectedRevision?.state || null,
        stale: snapshot.selectionStale, activeCommit: snapshot.selectedSource.active_commit,
        documentPath: snapshot.selectedDocument?.path || null } : null;
      const key = JSON.stringify([selected?.sourceId, selected?.commit]);
      if (key !== selectionKey && selected) {
        elements.fields.sourceId.value = selected.sourceId;
        elements.fields.commit.value = selected.commit || "";
      }
      selectionKey = key; updateContext();
    },
    dispose() {
      disposed = true; focusAfterConfirmation = null; owner.dispose();
      for (const [element, type, handler] of listeners) element.removeEventListener(type, handler);
      render(owner.getSnapshot());
    },
  };
}

async function loadCatalogSources() {
  await catalogPanel?.refreshSources();
}

function renderPolicyList() {
  const list = findAdminElement("div", "#policies-list");
  if (list) {
    list.innerHTML = renderPolicies(state.policies, state.selectedPolicyId);
  }
  syncAgentActions();
}

/** @type {Set<string>} */
const pendingDecisions = new Set();

function syncApprovalButtons() {
  const allowed = canExecuteJobs(adminAccounts.getSnapshot());
  for (const button of adminElements("button", "[data-approve-approval-id], [data-reject-approval-id]")) {
    const id = button.dataset.approveApprovalId || button.dataset.rejectApprovalId;
    button.disabled = !allowed || !id || pendingDecisions.has(id);
  }
}

function wireApprovalButtons() {
  syncApprovalButtons();
  for (const button of adminElements("button", "[data-approve-approval-id], [data-reject-approval-id]")) {
    button.addEventListener("click", () => {
      const id = button.dataset.approveApprovalId || button.dataset.rejectApprovalId;
      if (!id || pendingDecisions.has(id) || !canExecuteJobs(adminAccounts.getSnapshot())) return;
      const generation = api.getAuthGeneration();
      pendingDecisions.add(id);
      syncApprovalButtons();
      decideApproval(id, button.dataset.approveApprovalId ? "approve" : "reject")
        .catch(error => { if (generation === api.getAuthGeneration()) showUiError(error); })
        .finally(() => {
          if (generation !== api.getAuthGeneration()) return;
          pendingDecisions.delete(id);
          syncApprovalButtons();
        });
    });
  }
}

async function loadApprovalsJobsAndAudit() {
  const generation = api.getAuthGeneration();
  const [approvals, jobs, remediations] = await Promise.all([
    api.listApprovals("pending"),
    api.listJobs(),
    api.listRemediations({ limit: DETAIL_PAGE_LIMIT }),
  ]);
  if (api.getAuthGeneration() !== generation) return;
  loadedJobs = parseViewArray(jobs,isJobView,"Job");
  requireAdminElement("div", "#approvals-list").innerHTML = renderApprovals(parseViewArray(approvals,isApprovalView,"Approval"), loadedJobs);
  wireApprovalButtons();
  renderJobHistory();
  state.remediations = parseViewArray(remediations,isRemediationView,"Remediation");
  renderRemediationList();
  await loadAuditPage();
}

function renderRemediationList() {
  const list = findAdminElement("div", "#remediations-list");
  if (!list) {
    return;
  }
  list.innerHTML = renderRemediations(state.remediations, state.selectedRemediationId);
}

function selectedRemediation() {
  return state.remediations.find((item) => item.id === state.selectedRemediationId) || null;
}

/** @param {RemediationView|null} remediation */
function syncRemediationForm(remediation) {
  if (!remediation) {
    return;
  }
  requireAdminElement("input", "#remediation-id").value = remediation.id || "";
  if (remediation.job_id) {
    requireAdminElement("input", "#remediation-job-id").value = remediation.job_id;
  }
  requireAdminElement("pre", "#remediation-result").textContent = renderRemediationActionResult(remediation);
}

function readRemediationForm() {
  return {
    remediationId: findAdminElement("input", "#remediation-id")?.value.trim() || "",
    approvalId: findAdminElement("input", "#remediation-approval-id")?.value.trim() || "",
    jobId: findAdminElement("input", "#remediation-job-id")?.value.trim() || "",
    runbookDocument: findAdminElement("textarea", "#remediation-runbook-document")?.value || "",
  };
}

/** @param {unknown} value */
function optionalString(value) {
  const text = String(value ?? "").trim();
  return text ? text : undefined;
}

/** @param {{remediationId:string}} form */
function requireRemediationId(form) {
  if (!form.remediationId) {
    throw new Error("Select or enter a remediation request first.");
  }
}

/** @param {{jobId:string}} form */
function requireRemediationJobId(form) {
  if (!form.jobId) {
    throw new Error("Enter the remediation job id.");
  }
}

/** @param {import('./types/admin-view.js').RemediationActionView|null|undefined} response */
export function renderRemediationActionResult(response) {
  const remediation = response?.remediation || response || {};
  const lines = [
    `remediation_id=${remediation.id || ""}`,
    `policy_id=${remediation.policy_id || ""}`,
    `agent_id=${remediation.agent_id || ""}`,
    `status=${remediation.status || ""}`,
    `runbook_ref=${remediation.runbook_ref || ""}`,
    `job_id=${remediation.job_id || response?.job_id || ""}`,
  ];
  if (response?.approval) {
    lines.push(`approval_id=${response.approval.id || ""}`);
    lines.push(`approval_status=${response.approval.status || ""}`);
  }
  if (response?.assignment_count !== undefined) {
    lines.push(`assignment_count=${response.assignment_count}`);
  }
  return lines.join("\n");
}

async function loadRemediations() {
  syncAdminTokenFromInput({ requireToken: true });
  const remediations = await api.listRemediations({ limit: DETAIL_PAGE_LIMIT });
  state.remediations = parseViewArray(remediations,isRemediationView,"Remediation");
  if (
    state.selectedRemediationId &&
    !state.remediations.some((remediation) => remediation.id === state.selectedRemediationId)
  ) {
    state.selectedRemediationId = "";
  }
  renderRemediationList();
  if (state.selectedRemediationId) {
    syncRemediationForm(selectedRemediation());
  }
}

async function requestRemediationApproval() {
  syncAdminTokenFromInput({ requireToken: true });
  const form = readRemediationForm();
  requireRemediationId(form);
  const response = parseRemediationAction(await api.createRemediationApprovalRequest(form.remediationId, {
    approval_id: optionalString(form.approvalId),
    job_id: optionalString(form.jobId),
    reason: "requested from Web Admin",
    expires_in_seconds: 300,
  }));
  state.selectedRemediationId = response?.remediation?.id || form.remediationId;
  requireAdminElement("pre", "#remediation-result").textContent = renderRemediationActionResult(response);
  setStatus(`Requested remediation approval for ${state.selectedRemediationId}.`, "ok");
  await loadApprovalsJobsAndAudit();
}

async function approveRemediationJob() {
  syncAdminTokenFromInput({ requireToken: true });
  const form = readRemediationForm();
  requireRemediationId(form);
  requireRemediationJobId(form);
  if (!form.approvalId) {
    throw new Error("Enter the remediation approval id.");
  }
  if (!form.runbookDocument.trim()) {
    throw new Error("Enter the approved remediation runbook YAML.");
  }
  const response = parseRemediationAction(await api.approveRemediationJob(form.remediationId, {
    approval_id: form.approvalId,
    job_id: form.jobId,
    runbook_document: form.runbookDocument,
    timeout_seconds: 30,
    expires_in_seconds: 300,
    reason: "approved from Web Admin",
  }));
  state.selectedRemediationId = response?.remediation?.id || form.remediationId;
  const jobId = response?.job_id || form.jobId;
  jobObservation?.select(jobId);
  requireAdminElement("pre", "#remediation-result").textContent = renderRemediationActionResult(response);
  setStatus(`Created remediation job ${jobId}.`, "ok");
  await loadApprovalsJobsAndAudit();
}

/** @param {string|undefined} id @param {'approve'|'reject'} action */
async function decideApproval(id, action) {
  syncAdminTokenFromInput({ requireToken: true });
  if (!id) {
    throw new Error("Select an approval request first.");
  }
  const reason =
    typeof globalThis.prompt === "function"
      ? globalThis.prompt(`${action === "approve" ? "Approve" : "Reject"} reason`, "")
      : "";
  if (reason === null) {
    return;
  }
  const generation = api.getAuthGeneration();
  let decision = null;
  if (action === "approve") {
    decision = parseViewValue(await api.approveApproval(id, { reason: reason || "" }),isApprovalView,"Approval");
  } else {
    decision = parseViewValue(await api.rejectApproval(id, { reason: reason || "" }),isApprovalView,"Approval");
  }
  if (generation !== api.getAuthGeneration()) return;
  setStatus(`${action === "approve" ? "Approved" : "Rejected"} ${id}.`, "ok");
  await loadApprovalsJobsAndAudit();
  if (generation !== api.getAuthGeneration()) return;
  const jobIdToPoll = approvalDecisionJobToPoll(action, decision);
  if (jobIdToPoll) {
    jobObservation?.select(jobIdToPoll);
  }
}

async function expireDueApprovals() {
  syncAdminTokenFromInput({ requireToken: true });
  const response = parseViewValue(await api.expireApprovals(),isExpiredApprovalsView,"Approval expiry");
  setStatus(`Expired ${response?.expired_count ?? 0} approval request(s).`, "ok");
  await loadApprovalsJobsAndAudit();
}

async function loadPolicies() {
  const policies = await api.listPolicies();
  state.policies = parseViewArray(policies,isPolicyView,"Policy");
  if (state.selectedPolicyId && !state.policies.some((policy) => policy.id === state.selectedPolicyId)) {
    state.selectedPolicyId = "";
  }
  if (!state.selectedPolicyId) {
    state.selectedPolicyId = state.policies[0]?.id || "";
  }
  renderPolicyList();
}

/** @param {HTMLFormElement} form */
async function submitPolicy(form) {
  syncAdminTokenFromInput({ requireToken: true });
  const data = new FormData(form);
  const request = buildPolicySaveRequest({ source: data.get("policy-source") });
  const saved = parseViewValue(await api.savePolicy(request),isPolicyView,"Policy");
  state.selectedPolicyId = saved.id;
  setStatus(`Saved policy ${saved.id}.`, "ok");
  await loadPolicies();
}

async function assignSelectedPolicy() {
  syncAdminTokenFromInput({ requireToken: true });
  const {selectedPolicyId: policyId, selectedAgentId: agentId} = state;
  if (!canManageController(adminAccounts.getSnapshot()) || selectedAgent()?.revoked) return;
  const request = buildPolicyAssignmentRequest({
    policyId,
    agentId,
  });
  await api.assignPolicy(policyId, request);
  setStatus(`Assigned policy ${policyId} to ${agentId}.`, "ok");
  await refreshSelectedAgent();
}

async function scheduleSelectedPolicy() {
  syncAdminTokenFromInput({ requireToken: true });
  const {selectedPolicyId: policyId, selectedAgentId: agentId} = state;
  if (!canManageController(adminAccounts.getSnapshot()) || selectedAgent()?.revoked) return;
  const request = buildPolicyScheduleRequest({
    policyId,
    agentId,
    intervalSeconds: findAdminElement("input", "#policy-schedule-interval")?.value,
  });
  await api.schedulePolicyDrift(policyId, request);
  setStatus(`Scheduled drift for ${policyId} on ${agentId}.`, "ok");
  await refreshSelectedAgent();
}

/** @param {HTMLFormElement} form */
async function submitEnrollmentToken(form) {
  syncAdminTokenFromInput({ requireToken: true });
  const data = new FormData(form);
  const request = buildEnrollmentTokenRequest({
    labels: formText(data,"labels"),
    maxUses: formText(data,"max-uses"),
    expiresInSeconds: formText(data,"expires-in-seconds"),
  });
  const response = parseViewValue(await api.createEnrollmentToken(request),isCreatedEnrollmentView,"Enrollment");
  state.createdEnrollmentToken = response;
  requireAdminElement("pre", "#created-enrollment-token").textContent = renderCreatedEnrollmentToken(
    response,
    data.get("controller-url")?.toString() || "",
    data.get("agent-name")?.toString() || "",
  );
  setStatus(`Created enrollment token ${response.id}. Copy the token before refreshing.`, "ok");
  await loadEnrollmentTokens();
}

async function loadEnrollmentTokens() {
  const enrollmentTokens = await api.listEnrollmentTokens();
  requireAdminElement("div", "#enrollment-tokens-list").innerHTML = renderEnrollmentTokens(parseViewArray(enrollmentTokens,isEnrollmentView,"Enrollment"));
  adminElements("button", "[data-revoke-token-id]").forEach((button) => {
    button.addEventListener("click", () => {
      revokeEnrollmentToken(button.dataset.revokeTokenId).catch(showUiError);
    });
  });
}

/** @param {string|undefined} id */
async function revokeEnrollmentToken(id) {
  syncAdminTokenFromInput({ requireToken: true });
  if (!id) throw new Error("Select an enrollment token first.");
  await api.revokeEnrollmentToken(id);
  setStatus(`Revoked enrollment token ${id}.`, "ok");
  await loadEnrollmentTokens();
}

/** @type {object|null} */
let pendingAgentRevocation = null;
let agentInventoryVersion = 0;

function closeAgentRevokeDialog() {
  const dialog = findAdminElement("dialog", "#agent-revoke-dialog");
  if (dialog?.open) dialog.close();
  if (dialog) {
    delete dialog.dataset.agentId;
    requireAdminElement("p", "#agent-revoke-target", dialog).textContent = "";
  }
}

/** @param {string|undefined} agentId */
function revocableAgent(agentId) {
  const context = adminViewContext();
  const agent = selectedAgent();
  return agentId && agent?.id === agentId && !agent.revoked && !pendingAgentRevocation &&
    context.route === "agents" && context.authenticated && canManageController(adminAccounts.getSnapshot())
    ? agent
    : null;
}

/** @param {Event} event */
function openAgentRevokeDialog(event) {
  const agent = revocableAgent(adminClosest(event, "[data-revoke-agent]")?.dataset.revokeAgent);
  if (!agent) return;
  const dialog = requireAdminElement("dialog", "#agent-revoke-dialog");
  if (dialog.open) return;
  dialog.dataset.agentId = agent.id;
  requireAdminElement("p", "#agent-revoke-target", dialog).textContent = `${agent.name || agent.id}\n${agent.id}`;
  dialog.showModal();
}

async function revokeConfirmedAgentKey() {
  const dialog = requireAdminElement("dialog", "#agent-revoke-dialog");
  if (!dialog.open) return;
  const agent = revocableAgent(dialog.dataset.agentId);
  closeAgentRevokeDialog();
  if (!agent) return;
  syncAdminTokenFromInput({ requireToken: true });
  const request = {};
  pendingAgentRevocation = request;
  const trigger = findAdminElement("button", "[data-revoke-agent]");
  if (trigger) trigger.disabled = true;
  try {
    const updated = parseOptionalView(await api.revokeAgentKey(agent.id),isAgentView,"Agent");
    if (pendingAgentRevocation !== request) return;
    if (updated?.id !== agent.id || !updated.revoked) {
      throw new Error("The Controller did not confirm this Agent key was revoked.");
    }
    agentInventoryVersion += 1;
    state.agents = state.agents.map(item => item.id === agent.id ? updated : item);
    syncDirectAgents();
    renderAgentList();
    setStatus(`Revoked Agent key for ${agent.id}.`, "ok");
  } finally {
    if (pendingAgentRevocation === request) {
      pendingAgentRevocation = null;
      syncAgentActions();
    }
  }
  await refreshSelectedAgent();
  await loadAuditPage();
}

/** @param {HTMLFormElement} form */
async function submitStagedTrustBundle(form) {
  syncAdminTokenFromInput({ requireToken: true });
  const data = new FormData(form);
  const request = buildStagedTrustBundleRequest({
    previousPublicKeyPath: formText(data,"previous-public-key-path"),
    agentIds: formText(data,"agent-ids"),
    batchSize: formText(data,"batch-size"),
    maxFailures: formText(data,"max-failures"),
    ackTimeoutSeconds: formText(data,"ack-timeout-seconds"),
  });
  const response = parseViewValue(await api.stageControllerSigningTrustBundle({...request}),isRolloutView,"Signing rollout");
  const resultElement = findAdminElement("div", "#staged-trust-bundle-result");
  if (resultElement) {
    resultElement.classList.remove("empty");
    resultElement.innerHTML = renderStagedTrustBundleResult(response);
  }
  setStatus(
    `Ran staged signing tick: ${response?.rollout_state || "unknown"} (${response?.attempted_count ?? 0} attempted).`,
    "ok",
  );
  await Promise.all([loadSigningRotationStatus(), loadAuditPage()]);
}

/** @param {unknown} selector @param {string} targetSelector @param {AbortSignal} [signal] */
async function previewTargets(selector, targetSelector, signal) {
  syncAdminTokenFromInput({ requireToken: true });
  const request = buildSelectorPreviewRequest({ selector });
  const target = document.querySelector(targetSelector);
  if (target) {
    target.classList.remove("empty");
    target.innerHTML = '<div class="empty">Loading selector preview...</div>';
  }
  try {
    const response = await api.previewSelector(request, { signal });
    signal?.throwIfAborted();
    const preview = parseViewValue(response,isSelectorPreviewView,"Selector preview");
    if (target) {
      target.innerHTML = renderSelectorPreview(preview);
    }
    return preview;
  } catch (error) {
    signal?.throwIfAborted();
    if (target) {
      target.innerHTML = `<div class="preview-warning">${escapeHtml(error instanceof Error ? error.message : "Selector preview failed.")}</div>`;
    }
    throw error;
  }
}

/** @param {import('./types/admin-view.js').AgentView} agent */
function directAgentLabel(agent) {
  return agent.name ? `${agent.name} · ${agent.id}` : agent.id;
}

/** Keep selection, confirmation and in-flight preview local to one submission form.
 * @param {"command"|"runbook"} kind */
function directTargets(kind) {
  const prefix = "#" + kind + "-";
  const formId = kind === "command" ? "#run-command-form" : "#runbook-form";
  const picker = () => requireAdminElement("select", prefix + "agent");
  const mode = () => requireAdminElement("select", prefix + "target-mode");
  const selector = () => requireAdminElement("input", prefix + "selector");
  const confirmation = () => requireAdminElement("input", formId + ' [name="confirm-risk"]');
  const summary = () => requireAdminElement("p", prefix + "agent-summary");
  const previewButton = () => requireAdminElement("button", "#preview-" + kind + "-targets");
  const previewId = prefix + "target-preview";
  /** @type {AbortController|null} */
  let pending = null;
  let changed = false;

  function clearConfirmation() {
    const checkbox = confirmation();
    const checked = checkbox.checked;
    checkbox.checked = false;
    changed = false;
    return checked;
  }

  function showAgent(emptyText = "Choose an Agent before running.") {
    const id = picker().value;
    const agent = state.agents.find(item => item.id === id);
    const notice = changed ? " — Target changed. Confirm execution for this Agent." : "";
    summary().textContent = agent ? directAgentLabel(agent) + notice : emptyText;
  }

  /** @param {AgentView} agent */
  function revoke(agent) {
    picker().value = "";
    clearConfirmation();
    showAgent(`${agent.id} key was revoked. Choose another Agent before running.`);
  }

  function sync() {
    const field = picker();
    const id = field.value;
    field.innerHTML = '<option value="">Choose an Agent</option>' + state.agents.map(agent => {
      const label = directAgentLabel(agent) + (agent.revoked ? " (key revoked)" : "");
      return `<option value="${escapeHtml(agent.id)}"${agent.revoked ? " disabled" : ""}>${escapeHtml(label)}</option>`;
    }).join("");
    if (!id) return;
    const agent = state.agents.find(item => item.id === id);
    if (agent?.revoked) return revoke(agent);
    if (agent) field.value = id;
    else clearConfirmation();
    showAgent("The selected Agent is no longer listed. Choose an Agent before running.");
  }

  function clearPreview() {
    pending?.abort();
    pending = null;
    requireAdminElement("div", previewId).innerHTML = renderSelectorPreview(null);
  }

  function reset() {
    const byLabel = mode().value === "selector";
    requireAdminElement("div", prefix + "agent-field").hidden = byLabel;
    summary().hidden = byLabel;
    requireAdminElement("div", prefix + "selector-field").hidden = !byLabel;
    requireAdminElement("div", previewId).hidden = !byLabel;
    previewButton().hidden = !byLabel;
    picker().value = "";
    selector().value = "";
    clearConfirmation();
    showAgent();
    clearPreview();
  }

  /** @param {string} value */
  async function preview(value) {
    syncAdminTokenFromInput({ requireToken: true });
    pending?.abort();
    const request = new AbortController();
    pending = request;
    try {
      const result = await previewTargets(value, previewId, request.signal);
      request.signal.throwIfAborted();
      return result;
    } finally {
      if (pending === request) pending = null;
    }
  }

  function bind() {
    mode().addEventListener("change", reset);
    confirmation().addEventListener("change", () => {
      if (!confirmation().checked && pending) clearPreview();
    });
    picker().addEventListener("change", () => {
      changed = clearConfirmation() && Boolean(picker().value);
      showAgent();
    });
    selector().addEventListener("input", () => {
      const wasChecked = clearConfirmation();
      clearPreview();
      if (wasChecked) {
        requireAdminElement("div", previewId).textContent = "Target changed. Preview and confirm the new selection.";
      }
    });
    previewButton().addEventListener("click", () => {
      preview(selector().value).then(result => {
        setStatus(`Previewed ${selectorPreviewSelectedCount(result)} dispatchable target(s) from ${result?.matched_count ?? 0} match(es).`, "ok");
      }).catch(showUiError);
    });
  }

  function selectedId() {
    const field = picker();
    const id = field.value;
    const agent = state.agents.find(item => item.id === id);
    if (agent?.revoked) {
      revoke(agent);
      field.focus();
      throw new Error("This Agent key was revoked. Choose another Agent before running.");
    }
    if (!id || !agent) {
      field.focus();
      throw new Error("Choose an Agent before running.");
    }
    return id;
  }

  return { bind, reset, sync, showAgent, selectedId, preview, clearPreview };
}

function syncDirectAgents() {
  commandTargets.sync();
  runbookTargets.sync();
}

/** @param {Event} event */
function prepareCommandForAgent(event) {
  const agentId = adminClosest(event, "[data-prepare-command-agent]")?.dataset.prepareCommandAgent;
  const context = adminViewContext();
  const agent = selectedAgent();
  if (!agentId || context.route !== "agents" || !context.authenticated
    || !canExecuteJobs(adminAccounts.getSnapshot()) || agent?.id !== agentId || agent.revoked) return;

  const form = requireAdminElement("form", "#run-command-form");
  requireAdminElement("select", "#command-target-mode", form).value = "agent";
  commandTargets.reset();
  requireAdminElement("select", "#command-agent", form).value = agentId;
  commandTargets.showAgent();
  globalThis.location.hash = "run";
  applyAdminRoute();
  requireAdminElement("input", "#command-program", form).focus();
}

/** @param {import('./types/admin-view.js').SelectorPreviewView|null} preview */
function requireDispatchablePreviewTargets(preview) {
  if (selectorPreviewSelectedCount(preview) < 1) {
    throw new Error("Selector preview returned no dispatchable targets.");
  }
}

function showCommandArgumentMode() {
  const separate = requireAdminElement("select", "#command-args-mode").value === "separate";
  requireAdminElement("div", "#command-args-simple").hidden = separate;
  requireAdminElement("div", "#command-args-separate").hidden = !separate;
}

function renumberCommandArguments() {
  adminElements("div", "#command-argument-fields > .command-argument").forEach((row, index) => {
    const number = index + 1;
    requireAdminElement("span", ".command-argument-label", row).textContent = "Argument " + number;
    requireAdminElement("button", "button", row).setAttribute("aria-label", "Remove argument " + number);
  });
}

function addCommandArgument() {
  const fields = requireAdminElement("div", "#command-argument-fields");
  const row = document.createElement("div");
  row.className = "command-argument";
  row.innerHTML = `
    <label class="form-field">
      <span class="command-argument-label"></span>
      <textarea name="argument" rows="2" autocomplete="off" spellcheck="false" aria-describedby="command-args-help"></textarea>
    </label>
    <button type="button">Remove</button>`;
  fields.append(row);
  renumberCommandArguments();
  requireAdminElement("button", "button", row).addEventListener("click", () => {
    const neighbor = row.nextElementSibling || row.previousElementSibling;
    row.remove();
    renumberCommandArguments();
    const nextControl = neighbor
      ? requireAdminElement("textarea", "textarea", neighbor)
      : requireAdminElement("button", "#add-command-argument");
    nextControl.focus();
  });
  requireAdminElement("textarea", "textarea", row).focus();
}

/** @param {HTMLFormElement} form */
async function submitCommand(form) {
  syncAdminTokenFromInput({ requireToken: true });
  const data = new FormData(form);
  const args = formText(data, "args-mode") === "separate"
    ? data.getAll("argument").filter(value => typeof value === "string")
    : formText(data, "args");
  const byLabel = formText(data, "target-mode") === "selector";
  const selector = byLabel ? formText(data, "selector") ?? "" : "";
  const agentId = byLabel ? "" : commandTargets.selectedId();
  if (byLabel) requireDispatchablePreviewTargets(await commandTargets.preview(selector));
  const request = buildCommandJobRequest({
    agentId,
    selector,
    program: data.get("program"),
    args,
    confirmed: data.get("confirm-risk") === "on",
  });
  const response = await directSubmissions.command.submit(request);
  if (!response) return;
  jobObservation?.select(response.job_id);
  const pendingApproval = response.status === "pending_approval" || response.approval_request_id;
  if (pendingApproval) {
    setStatus(`Created ${response.job_id}; approval ${response.approval_request_id} is required.`, "ok");
    await loadApprovalsJobsAndAudit();
    return;
  }
  setStatus(`Created ${response.job_id} for ${response.target_count} target.`, "ok");
}

/** @param {HTMLFormElement} form */
async function submitRunbook(form) {
  syncAdminTokenFromInput({ requireToken: true });
  const data = new FormData(form);
  const byLabel = formText(data, "target-mode") === "selector";
  const selector = byLabel ? formText(data, "selector") ?? "" : "";
  const agentId = byLabel ? "" : runbookTargets.selectedId();
  if (byLabel) requireDispatchablePreviewTargets(await runbookTargets.preview(selector));
  const request = buildRunbookJobRequest({
    agentId,
    selector,
    document: data.get("runbook-document"),
    confirmed: data.get("confirm-risk") === "on",
  });
  const response = await directSubmissions.runbook.submit(request);
  if (!response) return;
  jobObservation?.select(response.job_id);
  const pendingApproval = response.status === "pending_approval" || response.approval_request_id;
  const statusText = pendingApproval
    ? `Runbook job ${response.job_id} requires approval ${response.approval_request_id}.`
    : `Runbook job ${response.job_id} created.`;
  requireAdminElement("pre", "#runbook-result").textContent = statusText;
  setStatus(statusText, "ok");
  await loadApprovalsJobsAndAudit();
}

/** @param {{getJob(id:string):Promise<unknown>,getJobOutput(id:string):Promise<unknown>}} apiClient @param {string} jobId */
export async function pollJobOutputOnce(apiClient, jobId) {
  const [rawJob, rawChunks] = await Promise.all([apiClient.getJob(jobId), apiClient.getJobOutput(jobId)]);
  const job=parseOptionalView(rawJob,isJobView,"Job");
  const chunks=parseViewArray(rawChunks,isOutputChunkView,"Job output");
  if (Array.isArray(chunks) && chunks.length > 0) {
    return {
      text: renderJobOutput(chunks, { jobId, job }),
      terminal: isTerminalJob(job),
    };
  }
  return {
    text: renderJobOutputStatus(job || { id: jobId }, {
      jobId,
      attempt: 1,
      maxAttempts: 1,
    }),
    terminal: isTerminalJob(job),
  };
}

/** @param {{job?:JobView|null,chunks?:readonly OutputChunkView[],jobId?:string}} [options] */
export function renderJobOutputAfterPolling({ job = null, chunks = [], jobId = "" } = {}) {
  if (Array.isArray(chunks) && chunks.length > 0) {
    return renderJobOutput(chunks, { jobId, job });
  }
  return renderJobOutputStatus(job || { id: jobId }, {
    jobId,
    attempt: JOB_OUTPUT_POLL_ATTEMPTS,
    maxAttempts: JOB_OUTPUT_POLL_ATTEMPTS,
  });
}

/** @param {Event} event */
async function handleJobArtifactClick(event) {
  const button = adminClosest(event,"[data-artifact-id]");
  if (!button) {
    return;
  }
  const artifactId = button.dataset.artifactId || "";
  const jobId = button.dataset.artifactJobId || jobObservation?.getJobId() || "";
  if (!artifactId || !jobId) {
    return;
  }
  await jobObservation?.showArtifact(jobId, artifactId);
}

function boot() {
  wireAccountForms();
  void restoreAdminSession();
  applyAdminRoute();
  globalThis.addEventListener?.("hashchange", () => {
    applyAdminRoute({ focus: currentAdminRoute() !== appliedAdminRoute });
    onAccountState(adminAccounts.getSnapshot());
    if (currentAdminRoute() === "settings") void refreshAccountMetadata();
  });
  globalThis.addEventListener?.("pagehide", () => {
    storagePageSuspended=true;syncStorageContext();
    adminAccounts.suspend();
    for (const submission of Object.values(directSubmissions)) submission.setContext({ authenticated: false, authGeneration: api.getAuthGeneration() });
    jobObservation?.setContext(adminViewContext(""));
    void catalogPanel?.setContext(adminViewContext(""));
  });
  globalThis.addEventListener?.("pageshow", event => {
    storagePageSuspended=false;
    applyAdminRoute(); onAccountState(adminAccounts.getSnapshot());
    if (event.persisted) void restoreAdminSession();
  });
  document.addEventListener?.("visibilitychange",()=>syncStorageContext());
  for (const [kind, submission] of Object.entries(directSubmissions)) {
    document.querySelector("#" + kind + "-check-submission")?.addEventListener("click", () => {
      void submission.check().then(job => { if (job) jobObservation?.select(job.id); });
    });
  }
  const form = findAdminElement("form", "#admin-auth");
  if (!form) {
    return;
  }
  const warning = findAdminElement("section", "#transport-warning");
  if (warning && globalThis.location?.protocol === "http:") {
    warning.hidden = false;
  }
  const transport = findAdminElement("span", ".transport-chip");
  if (transport) {
    transport.textContent = globalThis.location?.protocol === "https:" ? "HTTPS" : "HTTP · test only";
    transport.dataset.secure = String(globalThis.location?.protocol === "https:");
  }
  findAdminElement("div", "#job-artifacts")?.addEventListener("click", (event) => {
    handleJobArtifactClick(event).catch(showUiError);
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    setAdminToken(readAdminTokenInput());
    refreshAll().catch(showUiError);
  });
  findAdminElement("button", "#clear-admin-token")?.addEventListener("click", () => {
    setAdminToken("");
    requireAdminElement("input", "#admin-token").value = "";
    setStatus("Admin token cleared. Job observation stopped; running jobs are not canceled.");
  });
  findAdminElement("input", "#admin-token")?.addEventListener("input", () => {
    if (state.token && readAdminTokenInput() !== state.token) setAdminToken("");
  });
  findAdminElement("input", "#job-id-filter")?.addEventListener("input", renderJobHistory);
  findAdminElement("div", "#jobs-list")?.addEventListener("click", (event) => {
    const button = adminClosest(event,"[data-job-id]");
    if (!button?.dataset.jobId || !jobObservation) return;
    jobObservation.select(button.dataset.jobId);
    const context = adminViewContext();
    if ((context.route === "run" || context.route === "runbooks") && context.authenticated) {
      findAdminElement("article", "#selected-job")?.focus();
    }
  });
  const runForm = findAdminElement("form", "#run-command-form");
  if (runForm) {
    requireAdminElement("select", "#command-args-mode").addEventListener("change", showCommandArgumentMode);
    requireAdminElement("button", "#add-command-argument").addEventListener("click", addCommandArgument);
    commandTargets.bind();
    runForm.addEventListener("submit", (event) => {
      event.preventDefault();
      submitCommand(runForm).catch(showUiError);
    });
  }
  const runbookForm = findAdminElement("form", "#runbook-form");
  if (runbookForm) {
    runbookForm.addEventListener("submit", (event) => {
      event.preventDefault();
      submitRunbook(runbookForm).catch(showUiError);
    });
    runbookTargets.bind();
  }
  const policyForm = findAdminElement("form", "#policy-form");
  if (policyForm) {
    policyForm.addEventListener("submit", (event) => {
      event.preventDefault();
      submitPolicy(policyForm).catch(showUiError);
    });
  }
  findAdminElement("input", "#agent-filter")?.addEventListener("input", renderAgentList);
  const agentsList = findAdminElement("div", "#agents-list");
  if (agentsList) {
    agentsList.addEventListener("click", handleAgentsListClick);
  }
  const agentDetail = findAdminElement("div", "#agent-detail");
  agentDetail?.addEventListener("click", prepareCommandForAgent);
  agentDetail?.addEventListener("click", openAgentRevokeDialog);
  findAdminElement("dialog", "#agent-revoke-dialog")?.addEventListener("cancel", event => {
    event.preventDefault();
    closeAgentRevokeDialog();
  });
  findAdminElement("button", "#cancel-agent-revoke")?.addEventListener("click", closeAgentRevokeDialog);
  findAdminElement("button", "#confirm-agent-revoke")?.addEventListener("click", () => {
    revokeConfirmedAgentKey().catch(showUiError);
  });
  const policiesList = findAdminElement("div", "#policies-list");
  if (policiesList) {
    policiesList.addEventListener("click", (event) => {
      const button = adminClosest(event,"[data-policy-id]");
      if (!button?.dataset?.policyId) {
        return;
      }
      state.selectedPolicyId = button.dataset.policyId;
      for (const row of adminElements("button", "[data-policy-id]", policiesList)) {
        row.classList.toggle("selected", row === button);
      }
      syncAgentActions();
    });
  }
  findAdminElement("button", "#refresh-signing-rotation")?.addEventListener("click", () => {
    try {
      syncAdminTokenFromInput({ requireToken: true });
      loadSigningRotationStatus()
        .then(() => setStatus("Refreshed controller signing status.", "ok"))
        .catch(showUiError);
    } catch (error) {
      showUiError(error);
    }
  });
  const stagedTrustBundleForm = findAdminElement("form", "#staged-trust-bundle-form");
  if (stagedTrustBundleForm) {
    stagedTrustBundleForm.addEventListener("submit", (event) => {
      event.preventDefault();
      submitStagedTrustBundle(stagedTrustBundleForm).catch(showUiError);
    });
  }
  findAdminElement("button", "#expire-approvals")?.addEventListener("click", () => {
    expireDueApprovals().catch(showUiError);
  });
  findAdminElement("button", "#refresh-catalog")?.addEventListener("click", () => {
    loadCatalogSources().catch(showUiError);
  });
  findAdminElement("button", "#refresh-audit")?.addEventListener("click", () => {
    loadAuditPage().catch(showUiError);
  });
  const viewJobAudit = findAdminElement("button", "#view-job-audit");
  viewJobAudit?.addEventListener("click", () => {
    const jobId = jobObservation?.getJobId();
    if (viewJobAudit.hidden || !jobId) return;
    setAuditJob(jobId);
    globalThis.location.hash = "audit";
  });
  findAdminElement("div", "#audit-list")?.addEventListener("click", (event) => {
    const jobId = adminClosest(event, "[data-audit-job-id]")?.dataset.auditJobId;
    const context = adminViewContext();
    if (!jobId || !jobObservation || context.route !== "audit" || !context.authenticated) return;
    jobObservation.select(jobId);
    globalThis.location.hash = "run";
    applyAdminRoute();
    findAdminElement("article", "#selected-job")?.focus();
  });
  findAdminElement("a", '[data-route-link="audit"]')?.addEventListener("click", () => {
    if (!auditJobId || currentAdminRoute() !== "audit") return;
    setAuditJob("");
    applyAdminRoute({ focus: true });
    loadAuditPage().catch(showUiError);
  });
  findAdminElement("button", "#load-more-audit")?.addEventListener("click", () => {
    loadAuditPage({ append: true }).catch(showUiError);
  });
  findAdminElement("div", "#remediations-list")?.addEventListener("click", (event) => {
    const button = adminClosest(event,"[data-remediation-id]");
    if (!button?.dataset?.remediationId) {
      return;
    }
    const id = button.dataset.remediationId;
    if (id !== state.selectedRemediationId || readRemediationForm().remediationId !== id) {
      requireAdminElement("form", "#remediation-form").reset();
    }
    state.selectedRemediationId = id;
    for (const row of adminElements("button", "[data-remediation-id]")) {
      row.classList.toggle("selected", row === button);
    }
    syncRemediationForm(selectedRemediation());
  });
  findAdminElement("button", "#refresh-remediations")?.addEventListener("click", () => {
    loadRemediations()
      .then(() => setStatus("Refreshed remediation requests.", "ok"))
      .catch(showUiError);
  });
  findAdminElement("button", "#request-remediation-approval")?.addEventListener("click", () => {
    requestRemediationApproval().catch(showUiError);
  });
  findAdminElement("button", "#approve-remediation")?.addEventListener("click", () => {
    approveRemediationJob().catch(showUiError);
  });
  findAdminElement("button", "#assign-policy")?.addEventListener("click", () => {
    assignSelectedPolicy().catch(showUiError);
  });
  findAdminElement("button", "#schedule-policy")?.addEventListener("click", () => {
    scheduleSelectedPolicy().catch(showUiError);
  });
  findAdminElement("select", "#metrics-range")?.addEventListener("change", (event) => {
    const target=adminEventElement(event);
    if (!isAdminElement(target,"select")) return;
    const value = Number.parseInt(target.value, 10);
    state.metricsWindowMs = Number.isInteger(value) && value > 0 ? value : DEFAULT_TELEMETRY_WINDOW_MS;
    if (state.selectedAgentId) {
      refreshSelectedAgent().catch(showUiError);
    }
  });
  findAdminElement("button", "#refresh-telemetry")?.addEventListener("click", () => {
    try {
      syncAdminTokenFromInput({ requireToken: true });
      if (!state.selectedAgentId) {
        throw new Error("Select an agent before refreshing telemetry.");
      }
      setStatus(`Refreshing telemetry for ${state.selectedAgentId}...`);
      refreshSelectedAgent()
        .then(() => setStatus(`Refreshed telemetry for ${state.selectedAgentId}.`, "ok"))
        .catch(showUiError);
    } catch (error) {
      showUiError(error);
    }
  });
  const enrollmentForm = findAdminElement("form", "#enrollment-token-form");
  if (enrollmentForm) {
    enrollmentForm.addEventListener("submit", (event) => {
      event.preventDefault();
      submitEnrollmentToken(enrollmentForm).catch(showUiError);
    });
  }
}

if (typeof document !== "undefined") {
  boot();
}
