// 文件服务：列表、加密上传、下载解密（全部经由 Tauri → Rust）。
import { api } from "./api";
import type { DownloadResult, FileRow } from "./types";

export const listFiles = (query = ""): Promise<FileRow[]> => api.listFiles(1, 200, query);

export const detail = (fileId: string) => api.fileDetail(fileId);

export const download = (taskId: string, fileId: string, outPath: string, requestApproval = false): Promise<DownloadResult> =>
  api.downloadFile(taskId, fileId, outPath, requestApproval);

/// 只下载密文（.trd1）；自管模式下由本机 KEK 另行解密。
export const downloadCipher = (fileId: string, outPath: string) =>
  api.downloadCipher(fileId, outPath);

export const exchange = (taskId: string, fileId: string, requestNo: string, outPath: string) =>
  api.exchangeGrant(taskId, fileId, requestNo, outPath);

export function newTaskId(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  return `task-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
}
