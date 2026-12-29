import assert from "node:assert/strict";
import { test } from "node:test";

import { wallet } from "./wallet.js";

test("watch_receive re-resolves the current target after confirmation", async () => {
  const first = { account: "01".repeat(32), address: "first" };
  const second = { account: "02".repeat(32), address: "second" };
  const payment = { network: 4, fork: 0, asset: "00".repeat(32), amount: "9", valid_until: "11", memo: "" };
  let target = first;
  let submitted = 0;
  let lookups = 0;
  const client = wallet((operation, input) => {
    if (operation === "wallet/resolve") {
      assert.deepEqual(input, { name: "incoming", source: { head: true } });
      lookups++;
      return target;
    }
    assert.equal(operation, "wallet/payment-request");
    submitted++;
    return input.payment;
  });
  await assert.rejects(client.namedPaymentRequest("incoming", payment, (fixed, address) => {
    assert.equal(fixed.to, first.account);
    assert.equal(address, first.address);
    target = second;
    return true;
  }), { code: "stale-reference" });
  assert.equal(lookups, 2);
  assert.equal(submitted, 0);

  const actual = await client.namedPaymentRequest("incoming", payment, () => true);
  assert.deepEqual(actual, { ...payment, to: second.account });
  assert.equal(lookups, 4);
  assert.equal(submitted, 1);
});
