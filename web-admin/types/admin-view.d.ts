import type { CatalogReference, CommandJobInput, RunbookJobInput } from "./api.js";

/** Minimal read models consumed by static views; API effects validate untrusted input before use. */
export interface LabelView { key: string; value: string }
export interface AgentView {
  id: string;
  name?: string;
  labels?: readonly LabelView[];
  os?: string | null;
  arch?: string | null;
  hostname?: string | null;
  last_seen_age_seconds?: number | null;
  connected?: boolean;
  revoked?: boolean;
  status?: string;
  assigned_policy_ids?: readonly string[];
  capabilities?: readonly string[];
  capability_reported_at_ms?: number | null;
}
export interface TargetView {
  agent_id?: string;
  status?: string;
  connected?: boolean;
  revoked?: boolean;
  assignment_status?: string | null;
  task_id?: string | null;
  last_error?: string | null;
}
export interface ArtifactView {
  artifact_id?: string;
  job_id?: string;
  agent_id?: string;
  task_id?: string;
  retention_class?: string;
  checksum_sha256?: string;
  size_bytes?: number;
  content_bytes?: readonly unknown[];
}
export interface JobView {
  id?: string;
  status?: string;
  dispatch_state?: string;
  command_program?: string | null;
  command_args?: readonly string[];
  target_agents?: readonly TargetView[];
  target_count?: number;
  target_agent_ids?: readonly string[];
  assignment_summary?: Readonly<Record<string, number>> | null;
  rendered_artifacts?: readonly ArtifactView[];
  catalog_provenance?: CatalogReference | null;
  last_error?: string | null;
  expires_at_ms?: number | null;
}
export interface OutputChunkView { agent_id?: string; stream?: string; sequence?: unknown; data?: unknown }
export interface AuditView { category?: string; action?: string; actor?: string; target?: string; value_kind?: string; value?: unknown }
export interface ApprovalView { id: string; job_id?: string; status?: string; reason?: string; expires_at_ms?: number | null }
export interface RemediationView {
  id: string;
  updated_at_ms?: number | null;
  job_id?: string | null;
  verification_job_id?: string | null;
  origin_drift_report_id?: string | null;
  policy_id?: string;
  policy_name?: string;
  agent_id?: string;
  runbook_ref?: string;
  risk_summary?: string;
  status?: string;
  verification_assignment_status?: string | null;
  verification_evidence_status?: string | null;
  legacy_state?: string | null;
  lifecycle_source?: string;
}
export interface PolicyView { id: string; name?: string; version?: string | number }
export interface RemediationActionView extends Partial<RemediationView> {
  remediation?: RemediationView;
  approval?: { id?: string; status?: string };
  assignment_count?: number;
}
export interface PolicyAssignmentView { policy_id?: string; assigned_at_ms?: number | null }
export interface EnrollmentTokenView {
  id: string;
  revoked?: boolean;
  expires_at_epoch?: number | null;
  default_labels?: unknown;
  remaining_uses?: number;
  max_uses?: number;
  used_count?: number;
}
export interface CreatedEnrollmentView { id?: string; token?: string }
export interface SigningStatusView {
  controller_id?: unknown; persisted_record_present?: unknown; persisted_state?: unknown;
  readiness?: unknown; bootstrap_guard?: unknown; agent_trust_rollout?: unknown;
  active_signing_fingerprint_prefix?: unknown; selected_signing_fingerprint_prefix?: unknown;
  old_fingerprint_prefix?: unknown; new_fingerprint_prefix?: unknown;
  requested_at_ms?: unknown; validated_at_ms?: unknown; activated_at_ms?: unknown;
  old_key_verifies_until_ms?: unknown; retired_at_ms?: unknown; failed_at_ms?: unknown;
}
export interface RolloutView {
  controller_id?: unknown; persisted_state?: unknown; rollout_state?: unknown;
  current_fingerprint_prefix?: unknown; previous_fingerprint_prefix?: unknown;
  target_count?: unknown; planned_count?: unknown; attempted_count?: unknown; updated_count?: unknown;
  skipped_count?: unknown; failed_count?: unknown; already_current_count?: unknown;
  unavailable_count?: unknown; pending_count?: unknown; entries_count?: unknown;
  agent_results?: readonly {agent_id?:string;status?:string}[];
}
export interface SelectorPreviewView {
  matched_count?: unknown; selected_count?: unknown; disabled_count?: unknown; offline_count?: unknown;
  warnings?: readonly {message?:string;code?:string}[];
  agents?: readonly {agent_id?:string;name?:string;status?:string;selected_for_dispatch?:unknown;labels?:readonly LabelView[]}[];
}
export interface CpuView { logical_count?: unknown; usage_percent?: unknown; [field:string]: unknown }
export interface MemoryView { total_kb?: unknown; used_kb?: unknown; used_percent?: unknown; module_count_known?: unknown; module_count?: unknown }
export interface DiskPartitionView { name?: string; kind?: string; size_kb?: unknown }
export interface DiskDeviceView extends DiskPartitionView { partitions?: readonly DiskPartitionView[] }
export interface MountView { source?: string; mount_point?: string; fs_type?: string }
export interface DiskView {
  device_count?: unknown; mount_count?: unknown; root_total_kb?: unknown; root_filesystem?: unknown; root_fs_type?: unknown;
  used_percent?: unknown; used_kb?: unknown; total_kb?: unknown;
  devices?: readonly DiskDeviceView[]; mounts?: readonly MountView[];
}
export interface TelemetryBody {
  os?: string; arch?: string; hostname?: string;
  cpu?: CpuView | null; memory?: MemoryView | null; disk?: DiskView | null;
  network?: {interfaces?: readonly unknown[]} | null; process?: {count?: unknown} | null; service?: {failed_units_count?: unknown} | null;
  system_time_ms?: unknown;
  [field:string]: unknown;
}
export interface SnapshotView<T = TelemetryBody> {
  agent_system_time_ms?: unknown;
  collected_at_ms?: unknown;
  checked_at_ms?: unknown;
  body?: T | null;
  [field:string]: unknown;
}
export interface DriftView {
  report_id?: string;
  status?: string; policy_name?: string; agent_system_time_ms?: unknown; checked_at_ms?: unknown;
  acknowledged?: boolean; acknowledged_by?: string | null; resolved?: boolean; resolution_job_id?: string | null;
  expected?: unknown; actual?: unknown;
}
export interface AgentLogView { collected_at_ms?: unknown; line?: string }
export interface MetadataPage<T> { items?: readonly T[]; next_cursor?: string | null }
export interface ChartDefinition { label: string; unit: string; read(body:TelemetryBody): number | null }
export interface MetricPoint { time: number; value: number }
export interface AdminViewState {
  token: string;
  agents: AgentView[];
  policies: PolicyView[];
  remediations: RemediationView[];
  selectedAgentId: string;
  selectedPolicyId: string;
  selectedRemediationId: string;
  createdEnrollmentToken: CreatedEnrollmentView | null;
  metricsWindowMs: number;
  auditCursor: string;
  auditItems: AuditView[];
}
export interface RunbookControls { agentId?: string; selector?: unknown; document?: unknown; confirmed?: unknown }
export interface CommandControls { agentId?: string; selector?: unknown; program?: unknown; args?: string | readonly string[]; confirmed?: unknown }
export interface StagedTrustInput {
  batch_size: number; max_failures: number; ack_timeout_seconds: number;
  previous_public_key_path?: string; agent_ids?: string[];
}
export interface JobOutputOptions { jobId?: string; job?: JobView | null }
export interface JobStatusOptions { jobId?: string; attempt?: number; maxAttempts?: number; paused?: boolean; observing?: boolean }
export type DirectJobBody = CommandJobInput | RunbookJobInput;
export type DirectSubmissionPhase = "idle" | "submitting" | "checking" | "unknown" | "created" | "missing" | "rejected";
export interface DirectSubmissionView { phase:DirectSubmissionPhase; jobId:string; canSubmit:boolean; canCheck:boolean }
export interface DirectCreatedView { job_id:string; status:string; approval_request_id?:string|null; target_count?:number }
export interface DirectSubmissionOptions<Body extends {job_id:string}> {
  createJob(body:Body,options:{signal:AbortSignal}):Promise<unknown>;
  getJob(id:string,options:{signal:AbortSignal}):Promise<unknown>;
  onChange?(view:Readonly<DirectSubmissionView>):void;
  clock?:import('./ui-clock.js').TimerClock;
}
