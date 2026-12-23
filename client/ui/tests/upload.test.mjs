import test from "node:test";
import assert from "node:assert/strict";
import { uploadOne } from "../src/services/upload.ts";

test("同名文件按完整路径匹配，空项目使用默认值", async () => {
  const path = "B/report.pdf";
  const transport = {
    async uploadFiles(task, paths, project) {
      assert.deepEqual([task, paths, project], ["t", [path], "P-DEFAULT"]);
      return { results: [
        { path: "A/report.pdf", ok: true, outcome: { file_id: "a" } },
        { path, ok: false, retryId: "b", error: "timeout" },
      ] };
    },
  };
  const result = await uploadOne(transport, "t", { path }, "  ");
  assert.deepEqual(result, { ok: false, retryId: "b", error: "timeout" });
});

test("重试只使用原文件 ID，忽略新项目", async () => {
  const transport = { retryUpload: async (task, id) => ({ task, id }) };
  const result = await uploadOne(transport, "t", { retryId: "b" }, "new");
  assert.deepEqual(result, { ok: true, outcome: { task: "t", id: "b" } });
});

for (const [status, expected] of [["retained", "b"], ["missing", undefined], ["unknown", "b"]]) {
  test("重试失败后的缓存状态 " + status, async () => {
    const transport = {
      async retryUpload() { throw new Error("offline"); },
      async pendingUploads() {
        if (status === "unknown") throw new Error("unknown");
        return [{ file_id: status === "retained" ? "b" : "a" }];
      },
    };
    const result = await uploadOne(transport, "t", { retryId: "b" }, "P");
    assert.equal(result.ok, false);
    assert.equal(result.retryId, expected);
  });
}

test("上传只提交文件和项目，企业策略由客户端统一执行", async () => {
  const transport = {
    async uploadFiles(...args) {
      assert.deepEqual(args, ["job", ["abc.pdf"], "P-DEFAULT"]);
      return { results: [{ path: "abc.pdf", ok: true, outcome: { file_id: "file" } }] };
    },
  };
  const result = await uploadOne(transport, "job", { path: "abc.pdf" }, "");
  assert.equal(result.ok, true);
});
