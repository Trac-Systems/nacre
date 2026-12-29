import assert from "node:assert/strict";
import { test } from "node:test";

import { humanStep, serve } from "./serve.js";

test("provider and tab reads use the scoped serve routes", () => {
  const client = serve((operation, fields) => [operation, fields]);
  assert.deepEqual(client.providers(), ["serve/providers", { source: { head: true } }]);
  assert.deepEqual(client.providers({ height: "7" }, { limit: 2 }), [
    "serve/providers",
    { limit: 2, source: { height: "7" } },
  ]);
  assert.deepEqual(client.status(), ["serve/status", {}]);
  assert.deepEqual(client.tabs("aa"), ["serve/tabs", { account: "aa" }]);
  assert.deepEqual(client.earnings("aa", { cursor: "c" }), ["serve/earnings", { cursor: "c", account: "aa" }]);
});

test("income keeps signed totals apart from redeemed tabs across pages", async () => {
  const pages = [
    { items: [{ kind: "tab-signed", amount: "700" }], next_cursor: "next" },
    { items: [{ kind: "tab-redeemed", amount: "500" }], next_cursor: null },
  ];
  const seen = [];
  const client = serve(async (operation, fields) => {
    seen.push([operation, fields]);
    return pages.shift();
  });
  const { claims, redeemed } = await client.income("aa");
  assert.deepEqual(claims, [{ kind: "tab-signed", amount: "700" }]);
  assert.deepEqual(redeemed, [{ kind: "tab-redeemed", amount: "500" }]);
  assert.deepEqual(seen, [
    ["serve/earnings", { account: "aa" }],
    ["serve/earnings", { cursor: "next", account: "aa" }],
  ]);
});

test("tab totals and private checks use their rows, human actions stay local", () => {
  const client = serve((operation, fields) => [operation, fields]);
  const response = { type: "Response", id: "r", bytes: "9" };
  const budget = { account: "aa", key_id: 0, fee_cap: "0", spend_cap: "10", expiry: "12096", requests: 4 };
  assert.deepEqual(client.tabTotal("tt", response, budget), ["serve/tab-total", { tab: "tt", response, budget }]);
  const evidence = { type: "DisputeEvidence", id: "e", bytes: "9" };
  assert.deepEqual(client.check(evidence), ["serve/check", { evidence }]);
  assert.equal(client.dispute, undefined);
  assert.deepEqual(humanStep("serve/dispute").separateDisclosure, true);
  assert.deepEqual(humanStep("wallet/tab-redeem").commands, ["nacre wallet sign --tx REF", "nacre wallet submit --signed REF"]);
  assert.equal(humanStep("serve/tab-total"), null);
});
