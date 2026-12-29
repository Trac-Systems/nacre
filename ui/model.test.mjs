import assert from "node:assert/strict";
import { test } from "node:test";

import { model } from "./model.js";

test("follow policies and controls use the scoped model and job routes", () => {
  const client = model((operation, fields) => [operation, fields]);
  assert.deepEqual(client.follow(), ["model/follow", { head: true }]);
  assert.deepEqual(client.follow({ every: "12" }), ["model/follow", { every: "12" }]);
  assert.deepEqual(client.follow({ gain: "500" }), ["model/follow", { gain: "500" }]);
  assert.deepEqual(client.update(), ["model/update", { to: { head: true } }]);
  assert.deepEqual(client.status("job"), ["jobs/status", { job_id: "job" }]);
  assert.deepEqual(client.cancel("job"), ["jobs/cancel", { job_id: "job" }]);
});

test("slice preview and paging use the manifest request shapes", () => {
  const client = model((operation, fields) => [operation, fields]);
  const options = { source: { head: true }, codec: "safetensors", slice: "AA" };
  assert.deepEqual(client.preview(options), ["model/slices-preview", { export: options }]);
  assert.deepEqual(client.page("job", { cursor: "next" }), ["jobs/page", { job_id: "job", cursor: "next" }]);
});

test("export and file verification use the manifest request shapes", () => {
  const client = model((operation, fields) => [operation, fields]);
  const options = { source: { head: true }, codec: "safetensors", slice: "AA", path: "full" };
  const index = { type: "ExportIndex", id: "index", bytes: "80" };
  assert.deepEqual(client.export(options), ["model/export", { export: options }]);
  assert.deepEqual(client.verifyFile(index, "full/shard"), ["verify/export-file", { index, path: "full/shard" }]);
});
