// 展示工具：大小、时间、阶段与操作类型的中文文案。

export function formatSize(bytes: number): string {
  if (!bytes || bytes < 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`;
}

export function formatTime(ms: number): string {
  if (!ms) return "-";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(
    d.getMinutes(),
  )}:${pad(d.getSeconds())}`;
}

/** 服务端时间字符串（如 2026-12-21T10:00:00）→ 可读文本 */
export function formatServerTime(s: string): string {
  if (!s) return "-";
  return s.replace("T", " ").slice(0, 19);
}

export function stageText(stage: string): string {
  switch (stage) {
    case "hash":
      return "计算摘要";
    case "encrypt":
      return "本地加密";
    case "upload":
      return "上传密文";
    case "approval":
      return "等待客户批准";
    case "download":
      return "下载中";
    case "decrypt":
      return "本地解密";
    default:
      return stage;
  }
}

export function kindText(kind: string): string {
  switch (kind) {
    case "UPLOAD":
      return "加密上传";
    case "DOWNLOAD":
      return "下载解密";
    case "EXCHANGE":
      return "审批后解密";
    case "LOGIN":
      return "登录";
    case "DEVICE":
      return "设备操作";
    case "KEY":
      return "密钥轮换";
    default:
      return kind;
  }
}

export function resultText(result: string): string {
  switch (result) {
    case "OK":
      return "成功";
    case "FAIL":
      return "失败";
    case "PENDING":
      return "等待审批";
    default:
      return result;
  }
}

export function keyModeText(mode: string): string {
  if (mode === "SHARED_KEK") return "团队密钥";
  if (mode === "CLIENT_MANAGED" || mode === "CUSTOMER") return "本机审批";
  return "平台托管";
}

/** 授权申请操作类型 */
export function opText(op: string): string {
  switch (op) {
    case "PREVIEW":
      return "在线预览";
    case "DOWNLOAD":
      return "下载";
    case "EXPORT":
      return "导出";
    default:
      return op;
  }
}

/** 反向授权结果 */
export function authResultText(r: string): string {
  switch (r) {
    case "AUTO_APPROVED":
      return "自动批准";
    case "MANUAL_APPROVED":
      return "人工批准";
    case "REJECTED":
      return "已拒绝";
    case "DENIED_BY_POLICY":
      return "策略拒绝";
    case "PENDING":
      return "待审批";
    case "FAILED":
      return "处理失败";
    default:
      return r;
  }
}
