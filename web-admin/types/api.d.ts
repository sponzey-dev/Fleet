/** HTTP/UI transport inputs and minimal effect ports; responses remain untrusted until parsed. */
export type AdminRole = "owner" | "admin" | "operator" | "viewer";
export interface ReadOptions { signal?: AbortSignal }
export interface AuthOptions extends ReadOptions { csrfToken?: string }
export interface PageQuery extends ReadOptions {
  limit?: number | string | null;
  before?: string | null;
  after?: string | null;
}
export interface OutputQuery extends ReadOptions {
  after?: string;
  agentId?: string;
  stream?: string;
  limit?: number;
  maxBytes?: number;
}
export interface RemediationQuery { agentId?: string; policyId?: string; limit?: number | string }
export interface AuditQuery { category?: string; limit?: number; before?: string }
export type ClientRequestInit = Omit<RequestInit, "headers"> & { headers?: Record<string, string> };
export type FetchOptions = Omit<ClientRequestInit, "headers"> & { headers: Record<string, string> };
export interface ClientResponse {
  ok: boolean;
  status: number;
  headers?: { get(name: string): string | null };
  json(): Promise<unknown>;
}
export interface ApiClientOptions {
  fetchImpl?: (path: string, options: FetchOptions) => Promise<ClientResponse>;
  tokenProvider?: () => unknown;
  formatError?: (path: string, status: number) => string;
  onUnauthorized?: () => void;
}
export interface AdminLoginInput { username: string; password: string }
export interface AdminSetupInput { code: string; new_password: string }
export interface PasswordProof { current_password: string }
export interface OwnPasswordInput extends PasswordProof { new_password: string }
export interface PersonalTokenInput extends PasswordProof { label?: string }
export interface CreateAccountInput extends PasswordProof { username: string; display_name: string; role: AdminRole }
export interface ChangeAccountInput extends PasswordProof { display_name?: string; role?: AdminRole; disable?: boolean }
export interface TargetInput {
  target_agent_ids: readonly string[];
  selector?: string | null;
  matchLabels?: Readonly<Record<string, string>> | null;
  strategy?: Readonly<Record<string, unknown>> | null;
}
export interface CommandJobInput extends TargetInput {
  job_id: string;
  program: string;
  args?: readonly string[];
  timeout_seconds: number;
  confirmed_high_risk: boolean;
  confirmed_by?: string;
  expires_in_seconds?: number;
  nonce_prefix?: string | null;
}
export interface RunbookJobInput extends TargetInput {
  job_id: string;
  runbook_document: string;
  confirmed_high_risk: boolean;
  timeout_seconds?: number;
  confirmed_by?: string;
  expires_in_seconds?: number;
  nonce_prefix?: string | null;
}
export interface DriftJobInput extends TargetInput {
  job_id: string;
  policy_document: string;
  timeout_seconds?: number;
  created_by?: string;
  expires_in_seconds?: number;
  nonce_prefix?: string | null;
}
export interface CatalogReference { source_id: string; commit: string; path: string; checksum: string }
export interface CatalogJobInput extends CatalogReference, Partial<TargetInput> {
  job_id: string;
  timeout_seconds?: number;
  expires_in_seconds?: number;
  confirmed_high_risk?: boolean;
}
export interface SelectorInput { selector?: string | null; matchLabels?: Readonly<Record<string, string>> | null }
