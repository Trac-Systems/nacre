import assert from "node:assert/strict";
import { test } from "node:test";

import { home } from "./home.js";

test("chain history keeps each paging query and surfaces a replaced cursor", async () => {
  const calls = [];
  const at = { network: 4, fork: 0, height: "9", block_id: "01".repeat(32) };
  const id = "02".repeat(32);
  const reference = { type: "Receipt", id: "03".repeat(32), bytes: "77" };
  const client = home(async (operation, input) => {
    calls.push([operation, input]);
    if (input.cursor === "replaced") {
      throw Object.assign(new Error("The branch was replaced"), { code: "stale-cursor" });
    }
    return { items: [], next_cursor: input.cursor ? null : "continue" };
  });

  for (const [pager, operation, query] of [
    [client.blocks(undefined, 20), "chain/blocks", { source: { head: true }, limit: 20 }],
    [client.receipts(at, 1), "chain/receipts", { source: { at }, limit: 1 }],
    [client.search(id), "chain/search", { id }],
  ]) {
    const first = await pager.first();
    const last = await pager.next(first);
    assert.deepEqual(calls.splice(0), [
      [operation, query],
      [operation, { ...query, cursor: "continue" }],
    ]);
    assert.equal(pager.next(last), null);
  }

  await assert.rejects(client.blocks().next({ next_cursor: "replaced" }), { code: "stale-cursor" });
  calls.length = 0;
  await client.block(at);
  await client.tx(id);
  await client.read(reference, "0", 77);
  assert.deepEqual(calls, [
    ["chain/block", { source: { at } }],
    ["chain/tx", { id }],
    ["jobs/read", { id: reference.id, offset: "0", length: 77 }],
  ]);
});
