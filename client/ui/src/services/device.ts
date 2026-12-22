// 设备服务：查看、改名（本地）、吊销、重新注册。
import { api } from "./api";
import type { DeviceRow } from "./types";

export const list = (): Promise<DeviceRow[]> => api.listDevices();

export const rename = (name: string): Promise<void> => api.renameDevice(name);

export const disable = (deviceId: string, reason = "客户端主动吊销"): Promise<void> =>
  api.disableDevice(deviceId, reason);

export const reregister = (password: string) => api.reregister(password);

export function statusText(status: string): string {
  switch (status) {
    case "ACTIVE":
      return "正常";
    case "DISABLED":
      return "已吊销";
    case "PENDING":
      return "待审批";
    default:
      return status || "未知";
  }
}
