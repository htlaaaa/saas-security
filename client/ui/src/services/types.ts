// 与 Rust 命令返回结构保持一致的类型定义（字段均为后端序列化后的原名）。

export interface Profile {
  server_url: string;
  tenant_code: string;
  username: string;
  device_id: string;
  device_name: string;
  user_id: string;
  last_connected_at?: number | null;
}

export interface OperationStats {
  total_uploads: number;
  total_downloads: number;
  today_uploads: number;
  today_downloads: number;
  failed_ops: number;
}

export interface PendingUploadInfo {
  file_id: string;
  file_name: string;
  size: number;
  created_ms: number;
}

export interface KekVersionInfo {
  version: number;
  status: string;
  created_at_ms: number;
  rotated_from?: number | null;
  files: number;
}

export interface KekInfo {
  kek_id: string;
  active_version: number;
  algorithm: string;
  protected_by_os: boolean;
  versions: KekVersionInfo[];
}

export interface AuthPolicy {
  default_action: string;
  allowed_sources: string[];
  auto_ops: string[];
  manual_ops: string[];
  file_scope: string;
}

export interface PendingAuth {
  request_id: string;
  file_id: string;
  file_name: string;
  op_type: string;
  requester: string;
  reason: string;
  expires_at: string;
  received_ms: number;
  kek_id: string;
  kek_version: number;
}

export interface AuthHistory {
  request_id: string;
  file_id: string;
  file_name: string;
  op_type: string;
  requester: string;
  result: string;
  message: string;
  at_ms: number;
}

export interface ChannelStatus {
  connected: boolean;
  last_error: string;
  last_heartbeat_ms: number;
  device_id: string;
  kek_id: string;
  kek_version: number;
  policy: AuthPolicy;
  pending: PendingAuth[];
  recent: AuthHistory[];
}

export interface StateInfo {
  connected: boolean;
  profile: Profile;
  home: string;
  version: string;
  /** 当前默认加密模式（= tenant_mode，保留旧字段名兼容既有页面） */
  key_mode: string;
  /** SERVER_MANAGED / CLIENT_MANAGED / SHARED_KEK */
  tenant_mode?: string;
  device_protected_by_os: boolean;
  agent_protected_by_os: boolean;
  device_fingerprint: string;
  agent_key_id: string;
  pending_approvals: number;
  pending_uploads: PendingUploadInfo[];
  stats: OperationStats;
  channel?: ChannelStatus | null;
  client_kek?: KekInfo | null;
  /** 模式二：本机私钥与服务端公钥状态 MATCH / CREATED / MISMATCH / UNKNOWN */
  identity_state?: string;
  /** 模式二：企业共享密钥状态（不含任何密钥材料） */
  shared?: SharedStatus | null;
}

export interface SharedKekVersion {
  version: number;
  status: string;
  createdBy?: string | null;
  rotatedFromVersion?: number | null;
  createdAt?: string | null;
  envelopeCount?: number;
}

export interface SharedEnvelopeInfo {
  version?: number;
  status?: string;
  keyFingerprint?: string;
  kekId?: string;
}

export interface SharedKekInfo {
  kekId: string | null;
  activeVersion: number;
  algorithm?: string;
  versions: SharedKekVersion[];
  enrolled: boolean;
  myEnvelope?: SharedEnvelopeInfo | null;
  myEnvelopes?: SharedEnvelopeInfo[];
}

export interface JoinRequest {
  requestId: string;
  username: string;
  deviceName: string;
  requestedAt: string;
  fingerprint: string;
}

export interface SharedStatus {
  deviceStatus: string;
  requests: JoinRequest[];
  plmRequests?: { id: string; fileId: string; fileName: string; actor: string; purpose: "PREVIEW" | "DOWNLOAD"; expires: number }[];
  deliveries: { id: string; fileId: string; fileName: string; actor: string; expires: number }[];
  tenantMode: string;
  userId: string;
  username: string;
  role?: string | null;
  localFingerprint: string;
  protectedByOs: boolean;
  serverFingerprint: string;
  identityState: string;
  hasBackup: boolean;
  enrolled: boolean;
  shared: SharedKekInfo;
}

export interface SharedMember {
  userId: string;
  username: string;
  displayName?: string | null;
  role: string;
  status: string;
  hasKey: boolean;
  publicKey?: string | null;
  fingerprint?: string | null;
  keyVersion?: number | null;
  hasEnvelope: boolean;
  envelopeStatus: string;
}

export interface ConnectResult {
  server_url: string;
  tenant_code: string;
  username: string;
  user_id: string;
  device_id: string;
  device_fingerprint: string;
  device_protected_by_os: boolean;
  agent_key_id: string;
  agent_protected_by_os: boolean;
  mode: string;
  key_mode: string;
}

export interface FileRow {
  local_key_owner?: boolean | null;
  uploaded_by_me?: boolean;
  tenant_shared?: boolean;
  file_id: string;
  file_name: string;
  plain_size: number;
  cipher_size: number;
  plain_sha256: string;
  chunk_count: number;
  key_version: number;
  key_mode: string;
  shared_kek_id?: string | null;
  shared_kek_version?: number | null;
  created_at: string;
}

export interface DeviceRow {
  device_id: string;
  device_name: string;
  os_info: string;
  app_version: string;
  status: string;
  last_seen_time: string;
  create_time: string;
  current: boolean;
}

export interface Operation {
  id: number;
  kind: string;
  file_id: string;
  file_name: string;
  size: number;
  key_mode: string;
  result: string;
  error_code: string;
  error_message: string;
  elapsed_ms: number;
  created_at_ms: number;
}

export interface UploadOutcome {
  file_id: string;
  object_key: string;
  plain_size: number;
  cipher_size: number;
  plain_sha256: string;
  chunk_count: number;
  key_version: number;
  key_mode: string;
  elapsed_ms: number;
}

export interface DownloadOutcome {
  file_id: string;
  out_path: string;
  plain_size: number;
  plain_sha256: string;
  sha256_verified: boolean;
  grant_id: string;
  key_mode: string;
  elapsed_ms: number;
}

export type DownloadResult =
  | ({ status: "OK" } & DownloadOutcome)
  | { status: "PENDING"; file_id: string; request_no: string; message: string };

export interface TaskProgress {
  taskId: string;
  file: string;
  stage: string;
  done: number;
  total: number;
}

export interface CacheInfo {
  cache_bytes: number;
  db_bytes: number;
  home: string;
}

export interface UploadFileResult {
  retryId?: string | null;
  path: string;
  file: string;
  ok: boolean;
  outcome?: UploadOutcome;
  error?: string;
}
