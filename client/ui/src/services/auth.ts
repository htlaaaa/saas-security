// 登录/会话服务：只做参数校验与结果整理，认证逻辑全部在 Rust 侧。
import { api, describeError } from "./api";
import type { ConnectResult, StateInfo } from "./types";

export interface LoginInput {
  server: string;
  tenant: string;
  username: string;
  password: string;
  deviceName: string;
}

export function normalizeServer(url: string): string {
  const v = url.trim().replace(/\/+$/, "");
  if (!v) return "";
  if (!/^https?:\/\//i.test(v)) return `http://${v}`;
  return v;
}

export async function login(input: LoginInput): Promise<ConnectResult> {
  const server = normalizeServer(input.server);
  if (!server) throw new Error("请填写 Security Server 地址");
  if (!input.tenant.trim()) throw new Error("请填写企业编码");
  if (!input.username.trim()) throw new Error("请填写用户名");
  if (!input.password) throw new Error("请填写密码");
  try {
    return await api.connect({
      server,
      tenant: input.tenant.trim(),
      username: input.username.trim(),
      password: input.password,
      deviceName: input.deviceName.trim(),
    });
  } catch (e) {
    throw new Error(describeError(e));
  }
}

export async function logout(): Promise<void> {
  await api.logout();
}

export function loadState(): Promise<StateInfo> {
  return api.stateInfo();
}

export async function checkHealth(server?: string): Promise<{ ok: boolean; text: string }> {
  try {
    const h = await api.health(server === undefined ? undefined : normalizeServer(server));
    const status = String(h["status"] ?? "UP");
    const deps = h["dependencies"] as Record<string, unknown> | undefined;
    const detail = deps ? Object.entries(deps).map(([k, v]) => `${k}:${v}`).join(" / ") : "";
    return { ok: status === "UP", text: `服务端 ${status}${detail ? `（${detail}）` : ""}` };
  } catch (e) {
    return { ok: false, text: describeError(e) };
  }
}
