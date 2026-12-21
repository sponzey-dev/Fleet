import type { TimerClock, TimerHandle } from "./ui-clock.js";
import type { CatalogReference, CatalogJobInput } from "./api.js";

/** Body-free catalog metadata; these view objects never authorize execution. */
export interface CatalogSource { id: string; url: string; reference: string; active_commit: string | null }
export interface CatalogRevision {
  commit: string;
  state: "fetching" | "validating" | "ready" | "failed";
  document_count: number | null;
  failure: string | null;
}
export interface CatalogDocument { kind: "runbook" | "policy"; path: string; checksum: string }
export interface CatalogItems { sources: CatalogSource; revisions: CatalogRevision; documents: CatalogDocument }
export type CatalogLevel = keyof CatalogItems;
export type CatalogItem = CatalogItems[CatalogLevel];
export interface CatalogFailure { kind: string; status: number | null; retryable: boolean }
export interface ReadPosition { after: string | undefined; boundary: string | null; pageNumber: number }
export interface CatalogPage<T> {
  phase: "idle" | "loading" | "ready" | "error";
  items: readonly Readonly<T>[];
  after: string | undefined;
  nextAfter: string | null;
  pageNumber: number;
  error: Readonly<CatalogFailure> | null;
  lastRequest: ReadPosition | null;
}
export type CatalogPages = { [L in CatalogLevel]: CatalogPage<CatalogItems[L]> };
export interface PendingRead {
  controller: AbortController;
  timer: TimerHandle;
  context: object;
  sourceOwner: object;
  revisionOwner: object;
  position: ReadPosition;
}
export type CatalogPageView<T> = Readonly<Pick<CatalogPage<T>, "phase" | "items" | "pageNumber" | "error"> & {hasNext: boolean}>;
export interface CatalogSnapshot {
  active: boolean;
  selectedSource: Readonly<CatalogSource> | null;
  selectedRevision: Readonly<CatalogRevision> | null;
  selectedDocument: Readonly<CatalogDocument> | null;
  selectionStale: boolean;
  selectedRevisionActive: boolean;
  sources: CatalogPageView<CatalogSource>;
  revisions: CatalogPageView<CatalogRevision>;
  documents: CatalogPageView<CatalogDocument>;
}
export interface CatalogContext { route: string; authenticated: boolean; authGeneration?: number }
export interface CatalogReadOptions { limit: number; after?: string; signal: AbortSignal }
export interface CatalogReadApi {
  listCatalogSources(options: CatalogReadOptions): unknown;
  listCatalogRevisions(id: string, options: CatalogReadOptions): unknown;
  listCatalogDocuments(id: string, commit: string, options: CatalogReadOptions): unknown;
}
export interface CatalogExplorerOptions {
  api: CatalogReadApi;
  onChange?: (snapshot: Readonly<CatalogSnapshot>) => void;
  clock?: TimerClock;
}

export type CatalogAction = "register" | "sync" | "activate";
export interface SyncTarget { sourceId: string; operationId: string }
export interface CatalogRegistration { sourceId: string; url: string; reference: string }
export interface CatalogActivation { sourceId: string; commit: string }
export interface ActivationConfirmation extends CatalogActivation { activeCommit: string | null }
export interface CatalogActionInput { sourceId: string; url?: string; reference?: string; operationId?: string; commit?: string }
export type CatalogMutationArgs = ["register", CatalogRegistration] | ["sync", SyncTarget] | ["activate", CatalogActivation];
export interface SyncOperation {
  id: string;
  source_id: string;
  state: "in_progress" | "completed" | "failed" | "cancelled";
  commit: string | null;
  failure: string | null;
}
export interface CatalogActionSnapshot {
  active: boolean;
  busy: boolean;
  confirmation: Readonly<ActivationConfirmation> | null;
  operation: Readonly<SyncOperation> | null;
  observation: "idle" | "reading" | "waiting" | "stopped" | "done";
  message: string;
  tone: "neutral" | "ok" | "warning";
  canResume: boolean;
}
export interface ActivationSelectionInput {
  sourceId:string;commit:string|null;state:string|null;stale:boolean;activeCommit:string|null;documentPath:string|null;
}
export interface CatalogActionContext extends CatalogContext { selection?: ActivationSelectionInput | null }
export interface CatalogActionApi {
  registerCatalogSource(body: {source_id:string;url:string;reference:string}, options: {signal:AbortSignal}): unknown;
  startCatalogSync(sourceId: string, body: {operation_id:string}, options: {signal:AbortSignal}): unknown;
  activateCatalogRevision(sourceId: string, body: {commit:string}, options: {signal:AbortSignal}): unknown;
  getCatalogSyncOperation(sourceId: string, operationId: string, options: {signal:AbortSignal}): unknown;
}
export interface CatalogActionOptions {
  api: CatalogActionApi;
  onChange?: (snapshot: Readonly<CatalogActionSnapshot>) => void;
  onCommitted?: (action: CatalogAction) => void;
  clock?: TimerClock & { now?: () => number };
}

export interface ReviewedAgent {
  id: string;
  name: string;
  status: "online" | "offline" | "disabled" | "pending" | "busy" | "degraded";
  selected: boolean;
}
export interface CatalogPreview {
  ids: readonly string[];
  matched: number;
  disabled: number;
  offline: number;
  agents: readonly Readonly<ReviewedAgent>[];
}
export interface CatalogCreatedView { job_id: string; status: string; approval_request_id: string | null }
export interface CatalogIntent {
  reference: Readonly<CatalogReference>;
  selector: string;
  body: Readonly<CatalogJobInput & {target_agent_ids:readonly string[]}>;
}
export type CatalogJobPhase = "idle" | "reading" | "prepared" | "submitting" | "unknown" | "error" | "checking" | "missing" | "conflict" | "created";
export interface CatalogJobSnapshot {
  phase: CatalogJobPhase;
  message: string;
  body: string;
  preview: Readonly<CatalogPreview> | null;
  reference: Readonly<CatalogReference> | null;
  selector: string;
  confirmed: boolean;
  result: Readonly<CatalogCreatedView> | null;
  submittedReference: Readonly<CatalogReference> | null;
  submittedTargetIds: readonly string[] | null;
  jobId: string;
  active: boolean;
  eligible: boolean;
  busy: boolean;
  canPreview: boolean;
  canSubmit: boolean;
  canReconcile: boolean;
  canRetry: boolean;
  canReset: boolean;
}
export interface CatalogJobContext extends CatalogContext { selection?: unknown }
export interface CatalogJobApi {
  getCatalogDocumentDetail(sourceId:string,commit:string,path:string,options:{signal:AbortSignal}): unknown;
  previewSelector(body:{selector:string},options:{signal:AbortSignal}): unknown;
  createCatalogRunbookJob(body:CatalogIntent["body"],options:{signal:AbortSignal}): unknown;
  getJob(id:string,options:{signal:AbortSignal}): unknown;
}
export interface CatalogJobOptions {
  api: CatalogJobApi;
  onChange?: (view: Readonly<CatalogJobSnapshot>) => void;
  onCreated?: (result: Readonly<CatalogCreatedView>,options:{signal:AbortSignal}) => unknown;
  clock?: TimerClock;
  makeJobId?: () => unknown;
}
