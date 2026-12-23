import type { api } from "./api";
import type { UploadOutcome } from "./types";

type Transport = Pick<typeof api, "uploadFiles" | "retryUpload" | "pendingUploads">;
type Attempt = { ok: true; outcome: UploadOutcome } | { ok: false; error: unknown; retryId?: string };

export async function uploadOne(
  transport: Transport,
  taskId: string,
  item: { path: string; retryId?: string },
  project: string,
): Promise<Attempt> {
  const { path, retryId } = item;
  if (retryId) {
    try {
      return { ok: true, outcome: await transport.retryUpload(taskId, retryId) };
    } catch (error) {
      // 缓存丢失时允许重新加密。无法查询状态时保留原 ID，避免重复上传。
      const pending = await transport.pendingUploads().catch(() => undefined);
      const retained = pending?.some(p => p.file_id === retryId) ?? true;
      return { ok: false, error, retryId: retained ? retryId : undefined };
    }
  }

  try {
    const { results } = await transport.uploadFiles(taskId, [path], project.trim() || "P-DEFAULT");
    const result = results.find(r => r.path === path);
    if (result?.ok && result.outcome) return { ok: true, outcome: result.outcome };
    return {
      ok: false,
      error: result?.error || "未收到上传结果，请先在我的文件中核对",
      retryId: result?.retryId || undefined,
    };
  } catch (error) {
    return { ok: false, error };
  }
}
