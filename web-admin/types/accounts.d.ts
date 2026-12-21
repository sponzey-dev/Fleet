import type { ApiClient } from "../api-client.js";
import type { AdminRole } from "./api.js";
import type { TimerClock, TimerHandle } from "./ui-clock.js";

/** Safe human-account view data, separate from wire payloads and once-only secrets. */
export interface AccountUser {
  id: string;
  username: string;
  display_name: string;
  role: AdminRole;
  status: "active" | "pending_setup" | "disabled";
}
export interface PersonalTokenMetadata {
  id: string;
  label: string | null;
  created_at: number;
  expires_at: number;
  active: boolean;
}
export interface AccountFailure { kind: string; status: number; message: string }
export type AccountMode = "checking" | "legacy" | "personal" | "local_setup_required";
export interface AccountState {
  mode: AccountMode;
  phase: "loading" | "signed_out" | "authenticated" | "signing_out" | "error";
  user: Readonly<AccountUser> | null;
  expiresAt: number | null;
  busy: boolean;
  error: Readonly<AccountFailure> | null;
  message: string;
  users: readonly Readonly<AccountUser>[];
  userCursor: string | null;
  tokens: readonly Readonly<PersonalTokenMetadata>[];
  tokenCursor: string | null;
}
export interface OnceDelivery { kind: string; value: string; expiresAt: number }
export type AccountTimer = TimerHandle;
export type AccountClock = TimerClock;
export type AccountApi = Pick<ApiClient,
  "setAuthentication" | "getAuthStatus" | "getAdminSession" | "loginAdmin" | "logoutAdmin" |
  "completeAdminSetup" | "getAdminUsers" | "getAdminPersonalTokens" | "createAdminUser" |
  "changeAdminUser" | "resetAdminUserPassword" | "changeOwnAdminPassword" |
  "createAdminPersonalToken" | "revokeAdminPersonalToken">;
export interface AccountOptions {
  api: AccountApi;
  onChange?: (state: Readonly<AccountState>) => void;
  onOnce?: (delivery: Readonly<OnceDelivery>) => void;
  onInvalidate?: () => void;
  clock?: AccountClock;
  now?: () => number;
}
