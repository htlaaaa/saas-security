// Tauri 命令调用唯一入口：前端不接触任何密钥材料，所有加解密都在 Rust 侧完成。
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  CacheInfo,
  ConnectResult,
  DeviceRow,
  DownloadResult,
  FileRow,
  Operation,
  OperationStats,
  PendingUploadInfo,
  StateInfo,
  TaskProgress,
  UploadFileResult,
  UploadOutcome,
  AuthPolicy,
  ChannelStatus,
  KekInfo,
  SharedMember,
  SharedStatus,
} from "./types";

export const api = {
  stateInfo: () => invoke<StateInfo>("state_info"),

  connect: (args: {
    server: string;
    tenant: string;
    username: string;
    password: string;
    deviceName: string;
  }) => invoke<ConnectResult>("connect", args),

  logout: () => invoke<void>("logout"),

  health: (server?: string) => invoke<Record<string, unknown>>("health", { server }),

  listFiles: (page = 1, size = 200, query = "") =>
    invoke<FileRow[]>("list_files", { page, size, query }),

  fileDetail: (fileId: string) => invoke<Record<string, unknown>>("file_detail", { fileId }),

  uploadFiles: (taskId: string, paths: string[], project: string) =>
    invoke<{ taskId: string; results: UploadFileResult[] }>("upload_files", {
      taskId,
      paths,
      project,
    }),

  retryUpload: (taskId: string, fileId: string) =>
    invoke<UploadOutcome>("retry_upload", { taskId, fileId }),

  pendingUploads: () => invoke<PendingUploadInfo[]>("pending_uploads"),

  setSharing: (fileId: string, shared: boolean) => invoke<void>("set_file_sharing", { fileId, shared }),

  downloadFile: (taskId: string, fileId: string, outPath: string, requestApproval = false) =>
    invoke<DownloadResult>("download_file", { taskId, fileId, outPath, requestApproval }),

  downloadCipher: (fileId: string, outPath: string) =>
    invoke<{ status: string; size: number; out_path: string }>("download_cipher", { fileId, outPath }),

  exchangeGrant: (taskId: string, fileId: string, requestNo: string, outPath: string) =>
    invoke<{ status: string; outcome: { out_path: string } }>("exchange_grant", {
      taskId,
      fileId,
      requestNo,
      outPath,
    }),

  listDevices: () => invoke<DeviceRow[]>("list_devices"),

  disableDevice: (deviceId: string, reason: string) =>
    invoke<void>("disable_device", { deviceId, reason }),

  renameDevice: (name: string) => invoke<void>("rename_device", { name }),

  reregister: (password: string) => invoke<ConnectResult>("reregister", { password }),

  operations: (limit = 50) => invoke<Operation[]>("operations", { limit }),

  stats: () => invoke<OperationStats>("stats"),

  cacheInfo: () => invoke<CacheInfo>("cache_info"),

  clearCache: () => invoke<number>("clear_local_cache"),

  settingGet: (key: string) => invoke<string | null>("setting_get", { key }),

  settingSet: (key: string, value: string) => invoke<void>("setting_set", { key, value }),

  sha256OfFile: (path: string) => invoke<string>("sha256_of_file", { path }),

  fileStat: (path: string) =>
    invoke<{ path: string; name: string; size: number }>("file_stat", { path }),

  // ---------- 客户端自管 KEK（CLIENT_MANAGED） ----------
  clientKekInfo: () => invoke<KekInfo>("client_kek_info"),

  clientKekRotate: () => invoke<{ activeVersion: number; info: KekInfo }>("client_kek_rotate"),

  clientKekDisable: (version: number) =>
    invoke<{ info: KekInfo }>("client_kek_disable", { version }),

  clientKekBackup: (dest: string) =>
    invoke<{ path: string }>("client_kek_backup", { dest }),

  clientKekRestore: (src: string) => invoke<{ info: KekInfo }>("client_kek_restore", { src }),

  serverClientKeks: () => invoke<Record<string, unknown>>("server_client_keks"),

  // ---------- 反向授权通道 ----------
  channelStatus: () => invoke<ChannelStatus>("channel_status"),

  authDecide: (requestId: string, approve: boolean, reason: string) =>
    invoke<{ ok: boolean }>("auth_decide", { requestId, approve, reason }),

  policyGet: () => invoke<AuthPolicy>("policy_get"),

  policySet: (policy: AuthPolicy) => invoke<{ ok: boolean }>("policy_set", { policy }),

  /** 租户密钥模式（只读：由服务端下发，客户端不可修改） */
  tenantModeGet: () => invoke<string>("key_mode_get"),

  // ---------- 模式二：企业共享 KEK ----------
  portableFile: (src: string, dest: string, decrypt: boolean) =>
    invoke<void>("portable_file", { src, dest, decrypt }),
  decidePlm: (requestId: string, fileId: string, approve: boolean) =>
    invoke<void>("decide_plm", { requestId, fileId, approve }),
  deliver: (requestId: string, fileId: string, approve: boolean) =>
    invoke<void>("deliver_to_console", { requestId, fileId, approve }),
  joinTeam: () => invoke<void>("join_team_device"),
  decideTeam: (requestId: string, fingerprint: string, approve: boolean) =>
    invoke<void>("decide_team_device", { requestId, fingerprint, approve }),
  sharedKeyStatus: () => invoke<SharedStatus>("shared_key_status"),

  sharedKeyEnable: () =>
    invoke<{ status: string; message?: string; kekId?: string }>("shared_key_enable"),

  sharedKeyMembers: () =>
    invoke<{ total: number; records: SharedMember[] }>("shared_key_members"),

  sharedKeyGrant: (userId: string) =>
    invoke<{ status: string; message?: string }>("shared_key_grant", { userId }),

  sharedKeyRevoke: (userId: string) =>
    invoke<{ status: string; message?: string }>("shared_key_revoke", { userId }),

  sharedKeyRotate: () =>
    invoke<{ status: string; kekVersion?: number; distributed?: number; skipped?: number; message?: string }>(
      "shared_key_rotate",
    ),

  identityBackup: (passphrase: string) =>
    invoke<{ status: string; message?: string }>("identity_backup", { passphrase }),

  identityRestore: (passphrase: string) =>
    invoke<{ status: string; fingerprint?: string; message?: string }>("identity_restore", {
      passphrase,
    }),

  identitySync: () => invoke<{ state: string }>("identity_sync"),
};

/** 订阅 Rust 侧任务进度（加密/上传/下载/解密）。 */
export function onTaskProgress(cb: (p: TaskProgress) => void) {
  return listen<TaskProgress>("task-progress", (event) => cb(event.payload));
}

/** 把后端错误统一转成用户能看懂的中文文案。 */
export function describeError(e: unknown): string {
  const raw = typeof e === "string" ? e : e instanceof Error ? e.message : String(e);
  if (!raw) return "操作失败，请稍后重试";
  if (raw.includes("Connection refused") || raw.includes("connect error")) {
    return "无法连接 Security Server，请检查服务端地址与服务状态";
  }
  if (raw.includes("timed out") || raw.includes("timeout")) {
    return "请求超时，请检查网络或服务端状态";
  }
  return raw;
}
