import test from "node:test";
import assert from "node:assert/strict";
import { approvalAction, changeApproval } from "../src/services/approval.ts";

const initial = { auto_ops: ["preview", "EXPORT"], manual_ops: ["PREVIEW", "DOWNLOAD"], default_action: "DENY" };

test("旧策略存在重叠时按实际自动批准优先级显示", () => {
  assert.equal(approvalAction(initial, "PREVIEW"), "AUTO");
});

test("切换到人工审批后移除同一操作的自动批准规则", () => {
  const next = changeApproval(initial, "PREVIEW", "MANUAL");
  assert.equal(approvalAction(next, "PREVIEW"), "MANUAL");
  assert.deepEqual(next.auto_ops, ["EXPORT"]);
  assert.deepEqual(next.manual_ops, ["DOWNLOAD", "PREVIEW"]);
  assert.equal(approvalAction(initial, "PREVIEW"), "AUTO");
});

test("跟随默认规则清除两种显式配置，并保留默认拒绝", () => {
  const next = changeApproval(initial, "PREVIEW", "DEFAULT");
  assert.equal(approvalAction(next, "PREVIEW"), "DEFAULT");
  assert.equal(next.default_action, "DENY");
});
