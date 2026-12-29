import assert from "node:assert/strict";
import { test } from "node:test";

import { checker } from "./checker.js";

test("checker controls use the scoped compute, verification and job routes", () => {
  const client = checker((operation, fields) => [operation, fields]);
  const head = { head: true };
  const at = { height: "18" };
  assert.deepEqual(client.backends(), ["compute/scorer-backends", {}]);
  assert.deepEqual(client.benchmark("cpu"), ["compute/benchmark", { backend: "cpu", source: head }]);
  assert.deepEqual(client.budget(at), ["compute/budget", { source: at }]);
  assert.deepEqual(client.block(), ["verify/block", { source: head }]);
  assert.deepEqual(client.block(at, "all"), ["verify/block", { source: at, check: "all" }]);
  assert.deepEqual(client.edit("commit", at), ["verify/edit", { commit: "commit", source: at }]);
  assert.deepEqual(client.modelHash(), ["verify/model-hash", { source: head }]);
  assert.deepEqual(client.status("job"), ["jobs/status", { job_id: "job" }]);
  assert.deepEqual(client.page("job"), ["jobs/page", { job_id: "job" }]);
  assert.deepEqual(client.page("job", "next"), ["jobs/page", { job_id: "job", cursor: "next" }]);
  assert.deepEqual(client.read("object", "0", 4096), ["jobs/read", { id: "object", offset: "0", length: 4096 }]);
  assert.deepEqual(client.cancel("job"), ["jobs/cancel", { job_id: "job" }]);
});
