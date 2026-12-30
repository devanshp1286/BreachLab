export type SessionState = "enrollment_only" | "mfa_pending" | "active";
export type PlatformRole = "admin" | "auditor" | "standard";
export type ProjectRole = "project_owner" | "tester" | "viewer";

export interface ErrorDetailItem {
  field?: string;
  message?: string;
  code?: string;
}

export interface ApiErrorPayload {
  error_code: string;
  message: string;
  request_id?: string;
  retryable?: boolean;
  retry_after_seconds?: number;
  details?: ErrorDetailItem[];
}

export interface SessionBootstrapResponse {
  state: SessionState;
  csrf_token: string;
}

export interface LoginResponse {
  state: SessionState;
  csrf_token: string;
}

export interface MfaEnrollBeginResponse {
  secret: string;
  otpauth_uri: string;
}

export interface MfaEnrollConfirmResponse {
  state: SessionState;
  csrf_token: string;
  recovery_codes: string[] | null;
  remaining_recovery_codes: number;
  mfa_reset_banner: boolean;
}

export interface MfaVerifyResponse {
  state: SessionState;
  csrf_token: string;
  remaining_recovery_codes: number;
  low_recovery_codes_warning: boolean;
  mfa_reset_banner: boolean;
}

export interface StepUpResponse {
  csrf_token: string;
  step_up_expires_in_seconds: number;
}

export interface MeProfile {
  user_id: string;
  email: string;
  platform_role: PlatformRole;
  mfa_enrolled: boolean;
  mfa_reset_banner: boolean;
  remaining_recovery_codes: number;
  low_recovery_codes_warning: boolean;
  step_up_active: boolean;
}

export interface UserSessionItem {
  session_id: string;
  state: SessionState;
  ip_address: string | null;
  user_agent: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  step_up_active: boolean;
  is_current: boolean;
}

export interface ProjectSummary {
  project_id: string;
  slug: string;
  name: string;
  description: string | null;
  status: "active" | "archived" | "soft_deleted";
  legal_hold: boolean;
  legal_hold_reason: string | null;
  target_scope_version: number;
  scope_hash: string;
  max_authz_days: number;
  unredacted_export_enabled?: boolean;
  created_by: string;
  created_at: string;
  project_role?: ProjectRole;
}

export interface ProjectMember {
  project_id: string;
  user_id: string;
  email: string;
  platform_role: PlatformRole;
  role: ProjectRole;
  added_at: string;
}

export interface AdminUserSummary {
  user_id: string;
  email: string;
  platform_role: PlatformRole;
  status: "active" | "disabled" | "deactivated";
  mfa_enrolled?: boolean;
  mfa_reset_banner?: boolean;
  failed_attempts?: number;
  lockout_level?: number;
  locked_until?: string | null;
  created_at?: string;
  deactivated_at?: string | null;
}

export interface MfaResetRequestItem {
  request_id: string;
  target_user_id: string;
  target_email: string;
  requested_by_id: string;
  approved_by_id: string | null;
  ticket_ref: string;
  reason: string;
  status: "pending" | "approved" | "rejected" | "expired" | "executed";
  created_at: string;
  expires_at: string;
  decided_at: string | null;
}

export interface GlobalKillSwitchState {
  scope_key: string | null;
  stopped: boolean;
  global_stopped: boolean;
  effective_stopped: boolean;
  reason: string | null;
  engaged_by: string | null;
  engaged_at: string | null;
  resumed_by: string | null;
  resumed_at: string | null;
  version: number;
}

export type ScopeClassification = "unchanged" | "tightening" | "widening" | "ambiguous";
export type ScopeScheme = "any" | "http" | "https" | "ws" | "wss";

export interface ScopeRuleItem {
  rule_id?: string;
  rule_type: "include" | "exclude";
  scheme: ScopeScheme;
  host_pattern: string;
  is_wildcard?: boolean;
  cidr?: string | null;
  ports: number[];
  path_prefix: string;
  created_by?: string;
  created_at?: string;
}

export interface LabTargetItem {
  target_id: string;
  project_id: string;
  label: string;
  cidr: string;
  ports: number[];
  justification: string;
  expires_at: string;
  status: "active" | "revoked" | "expired";
  effective_status: "active" | "revoked" | "expired";
  lab_override: boolean;
  created_by: string;
  created_at: string;
  revoked_at: string | null;
  target_scope_version?: number;
  scope_hash?: string;
  classification?: ScopeClassification;
  invalidated_authz_count?: number;
  updated_authz_count?: number;
}

export interface ScopeResponse {
  project_id: string;
  target_scope_version: number;
  scope_hash: string;
  rules: ScopeRuleItem[];
  active_lab_targets: LabTargetItem[];
}

export interface ScopeDiffResponse {
  project_id: string;
  current_version: number;
  candidate_version: number;
  classification: ScopeClassification;
  invalidates_authorizations: boolean;
  affected_active_authorizations: number;
  old_scope_hash: string;
  new_scope_hash: string;
  reasons: string[];
  diff: Record<string, unknown>;
}

export interface PassthroughRuleItem {
  rule_id?: string;
  host_pattern: string;
  is_wildcard?: boolean;
  ports: number[];
  justification: string;
  created_by?: string;
  created_at?: string;
}

export interface PassthroughResponse {
  project_id: string;
  passthrough_hash: string;
  rules: PassthroughRuleItem[];
}

export interface AuthorizationEvidenceItem {
  evidence_id: string;
  original_filename: string;
  mime_type: string;
  size_bytes: number;
  sha256_hex: string;
  uploaded_by: string;
  uploaded_at: string;
}

export interface ExternalAuthorizer {
  name?: string;
  org?: string;
  reference?: string;
}

export interface AuthorizationRecord {
  authorization_id: string;
  project_id: string;
  target: ScopeRuleItem[];
  approved_scope_version: number;
  approved_scope_hash: string;
  effective_scope_version: number;
  effective_scope_hash: string;
  requester_id: string;
  requester_role: string;
  approver_id: string | null;
  approver_email: string | null;
  approver_role: string | null;
  external_authorizer: ExternalAuthorizer | null;
  start_at: string;
  expires_at: string;
  allowed_modes: string[];
  status: string;
  effective_status: string;
  expiring_7d: boolean;
  expiring_24h: boolean;
  revoked_at: string | null;
  revoked_by: string | null;
  revocation_reason: string | null;
  invalidated_at: string | null;
  invalidation_reason: string | null;
  superseded_by_id: string | null;
  evidence_count: number;
  evidence?: AuthorizationEvidenceItem[];
  created_at: string;
}

export type AuditOutcome = "allowed" | "denied" | "success" | "failure";

export interface AuditEventItem {
  event_id: string;
  seq_no: number;
  occurred_at: string;
  actor_user_id: string | null;
  service_id: string | null;
  actor_role: string;
  actor_ip: string | null;
  user_agent: string | null;
  session_id_hash: string | null;
  project_id: string | null;
  action: string;
  target_resource_type: string;
  target_resource_id: string | null;
  outcome: AuditOutcome;
  reason_code: string | null;
  lab_override: boolean;
  suppressed_count: number;
  metadata: Record<string, unknown>;
  prev_hash?: string;
  event_hash?: string;
}

export interface AuditVerifyResult {
  integrity_status: "OK" | "FAILED";
  checked_count: number;
  head_seq_no: number;
  head_event_hash: string;
  first_invalid_seq_no: number | null;
  failure_reason: string | null;
}

export interface ProjectKillSwitchState {
  scope_key?: string | null;
  project_id: string;
  stopped: boolean;
  global_stopped: boolean;
  effective_stopped: boolean;
  reason?: string | null;
  engaged_at?: string | null;
  resumed_at?: string | null;
  version?: number;
}

export interface ProxyCredentialSummary {
  credential_id: string;
  project_id: string;
  user_id: string;
  session_id: string;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
  active?: boolean;
}

export interface MintedProxyCredential extends ProxyCredentialSummary {
  secret: string;
}

export interface ProjectCaMetadata {
  ca_id: string;
  project_id: string;
  status: string;
  common_name: string;
  algorithm: string;
  cert_fingerprint_sha256: string;
  not_before: string;
  not_after: string;
  expired: boolean;
  expires_soon: boolean;
  days_remaining: number;
  created_by: string;
  created_at: string;
  rotated_at: string | null;
  rotated_by: string | null;
}

export interface ProjectCaResponse {
  project_id: string;
  ca: ProjectCaMetadata | null;
}

export interface ProxyTlsSettings {
  project_id: string;
  allow_invalid_upstream_tls: boolean;
}

export type InterceptItemKind =
  | "http_request"
  | "http_response"
  | "ws_client_to_server"
  | "ws_server_to_client";

export type InterceptItemStatus =
  | "held"
  | "forwarded"
  | "dropped"
  | "expired_dropped"
  | "kill_switch_dropped";

export interface InterceptSettings {
  project_id: string;
  intercept_http_requests: boolean;
  intercept_http_responses: boolean;
  intercept_ws_messages: boolean;
  queue_soft_cap: number;
  queue_hard_cap: number;
  hold_timeout_seconds: number;
  updated_by?: string | null;
  updated_at?: string | null;
}

export interface InterceptItemSummary {
  item_id: string;
  project_id: string;
  user_id: string;
  item_kind: InterceptItemKind;
  status: InterceptItemStatus;
  method: string | null;
  target_host: string;
  target_port: number;
  scheme: string;
  url_redacted: string;
  scope_hash_at_capture: string;
  authz_id: string | null;
  lab_override: boolean;
  payload_size_bytes: number;
  redacted_preview: string | null;
  preview_unavailable_reason: string | null;
  was_modified: boolean;
  created_at: string;
  expires_at: string;
  resolved_at: string | null;
  resolved_by: string | null;
}

export interface InterceptPayloadEnvelope {
  v: number;
  kind: InterceptItemKind;
  method?: string;
  scheme?: string;
  host?: string;
  port?: number;
  path?: string;
  status_code?: number;
  reason?: string;
  opcode?: "text" | "binary" | "close";
  headers?: Array<[string, string]>;
  body_b64?: string;
  payload_b64?: string;
  raw_b64?: string;
  truncated?: boolean;
}

export interface InterceptItemDetail extends InterceptItemSummary {
  payload: InterceptPayloadEnvelope | null;
}

export interface HistoryItemSummary {
  history_id: string;
  seq_no: number;
  project_id: string;
  user_id: string;
  protocol: "http/1.1" | "h2" | "ws" | "wss";
  method: string;
  scheme: "http" | "https" | "ws" | "wss";
  host: string;
  port: number;
  path_redacted: string;
  url_redacted: string;
  status_code: number | null;
  mime_type: string | null;
  duration_ms: number;
  request_bytes: number;
  response_bytes: number;
  encrypted_bytes: number;
  tls_version: string | null;
  request_truncated: boolean;
  response_truncated: boolean;
  is_binary: boolean;
  has_ws: boolean;
  body_parse_status: string;
  scope_rule_id: string | null;
  authz_id: string | null;
  lab_override: boolean;
  pinned: boolean;
  organizer_linked: boolean;
  notes_redacted: string;
  tags: string[];
  captured_at: string;
  expires_at: string | null;
  request_preview_redacted?: string | null;
  response_preview_redacted?: string | null;
  has_request_body?: boolean;
  has_response_body?: boolean;
}

export interface HistoryWsMessage {
  message_id: string;
  seq_no: number;
  direction: "client_to_server" | "server_to_client";
  opcode: "text" | "binary" | "close";
  payload_bytes: number;
  encrypted_bytes: number;
  body_parse_status: string;
  preview_redacted: string | null;
  has_payload: boolean;
  sent_at: string;
}

export interface HistoryItemDetail extends HistoryItemSummary {
  ws_messages: HistoryWsMessage[];
}

export interface HistorySearchResponse {
  items: HistoryItemSummary[];
  next_cursor: string | null;
  has_more: boolean;
}

export interface HistoryStorageStatus {
  project_id: string;
  history_item_count: number;
  history_encrypted_bytes: number;
  ws_message_count: number;
  ws_encrypted_bytes: number;
  total_encrypted_bytes: number;
  max_history_items: number;
  max_history_bytes: number;
  items_pct: number;
  bytes_pct: number;
  max_pct: number;
  warn_80_emitted_at: string | null;
  capacity_blocked: boolean;
  capacity_blocked_at: string | null;
  legal_hold: boolean;
  retention_days: number;
}

export interface HistoryRevealResponse {
  history_id: string;
  ws_message_id: string | null;
  part: "request" | "response" | "ws_message";
  is_empty: boolean;
  truncated: boolean;
  byte_length: number;
  sha256: string;
  content_b64: string;
  content_utf8: string | null;
  remask_after_seconds: number;
  remask_at: string;
}

export interface HistoryDeleteResponse {
  deleted_history_count: number;
  deleted_ws_count: number;
  freed_encrypted_bytes: number;
}
