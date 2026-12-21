/** Validated read-only views. Decimal strings preserve API precision; no field grants execution authority. */
export type StorageScope = "controller" | "agent";
export type StorageState = "normal" | "warning" | "blocked" | "unknown" | "stale";
export type StorageReason = "low_space" | "unavailable" | "stale" | "invalid_time" | "invalid_observation" | "unsupported";
export type StorageQuality = "complete" | "partial";
export type StorageFreshness = "fresh" | "stale" | "unknown" | "invalid_time";
export type StorageIssue = "unavailable" | "permission_denied" | "missing_path" | "unsafe_path" | "unsupported" | "invalid_capacity" | "timed_out" | "budget_exceeded" | "changed_during_probe";
export type GrowthReason = "first_sample" | "series_changed" | "incomplete" | "invalid_time";
export interface StorageGrowthView { readonly state:"measured"|"unknown"; readonly reason:GrowthReason|null; readonly deltaBytes:string|null; readonly elapsedMs:string|null }
export interface StoragePolicyView { readonly blockBytes:string; readonly warnBytes:string; readonly sampleIntervalMs:string; readonly displayMaxAgeMs:string; readonly admissionMaxAgeMs:string }
export interface StorageVolumeView { readonly id:string; readonly totalBytes:string; readonly availableBytes:string; readonly observedAtMs:string|null; readonly state:StorageState; readonly reason:StorageReason|null }
export interface StorageLocationView { readonly id:string; readonly volumeId:string|null; readonly issue:StorageIssue|null }
export interface StorageComponentView { readonly id:string; readonly present:boolean|null; readonly logicalBytes:string|null; readonly allocatedBytes:string|null; readonly completeness:StorageQuality; readonly entriesObserved:string|null; readonly issue:StorageIssue|null; readonly logicalGrowth:StorageGrowthView; readonly allocatedGrowth:StorageGrowthView }
export interface StorageJournalView { readonly observedAtMs:string|null; readonly usedReports:string|null; readonly usedBytes:string|null; readonly limitReports:string; readonly limitBytes:string; readonly finalReserveReports:string; readonly finalReserveBytes:string; readonly issue:StorageIssue|null }
export interface StorageDiagnosticView {
  readonly profile:"fleet_storage_v1"|null; readonly scope:StorageScope; readonly sequence:string|null;
  readonly state:StorageState; readonly reason:StorageReason|null; readonly completeness:StorageQuality;
  readonly capacityObservedAtMs:string|null; readonly usageObservedAtMs:string|null;
  readonly capacityElapsedMs:string|null; readonly usageElapsedMs:string|null; readonly usageFreshness:StorageFreshness;
  readonly policy:StoragePolicyView|null; readonly volumes:readonly StorageVolumeView[];
  readonly locations:readonly StorageLocationView[]; readonly components:readonly StorageComponentView[];
  readonly logicalJournal:StorageJournalView|null;
}
export type StorageReadPhase = "idle" | "unauthenticated" | "loading" | "ready" | "empty" | "error";
export type StorageReadError = "unavailable" | "invalid" | "authentication" | "forbidden" | "unsupported" | "timed_out";
export interface StoragePanelState { readonly phase:StorageReadPhase; readonly diagnostic:StorageDiagnosticView|null; readonly error:StorageReadError|null }
export interface StoragePanelOptions { scope:StorageScope; title:string; expanded?:boolean }
export interface StorageReadContext { route:string; authenticated:boolean; authGeneration:number; agentId?:string }
export interface StorageReadApi {
  getStorageStatus(options:{signal:AbortSignal}):Promise<unknown>;
  getLatestMetrics(agentId:string,options:{signal:AbortSignal}):Promise<unknown>;
}
export type StorageReaderClock = import('./ui-clock.js').TimerClock & {now():number};
