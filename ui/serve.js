// Human-only rows never go through the transport. The host reviews the
// imported Tx on its own terminal, then submits the signed bytes.
const HUMAN = {
  "serve/provider-register": false,
  "serve/provider-update": false,
  "wallet/stake": false,
  "wallet/unstake": false,
  "wallet/withdraw": false,
  "wallet/tab-redeem": false,
  "serve/dispute": true,
};

export function humanStep(operation) {
  if (!(operation in HUMAN)) {
    return null;
  }
  return {
    commands: ["nacre wallet sign --tx REF", "nacre wallet submit --signed REF"],
    separateDisclosure: HUMAN[operation],
  };
}

// The caller supplies its scoped local operation transport.
export function serve(call) {
  const head = { head: true };
  const earnings = (account, page = {}) => call("serve/earnings", { ...page, account });

  return {
    providers: (source = head, page = {}) => call("serve/providers", { ...page, source }),
    status: () => call("serve/status", {}),
    earnings,
    tabs: (account, page = {}) => call("serve/tabs", { ...page, account }),
    tabTotal: (tab, response, budget) => call("serve/tab-total", { tab, response, budget }),
    check: (evidence) => call("serve/check", { evidence }),

    // Signed totals are claims on open tabs. Only redemptions are income.
    async income(account) {
      const claims = [];
      const redeemed = [];
      let cursor;
      do {
        const page = await earnings(account, cursor === undefined ? {} : { cursor });
        for (const entry of page.items) {
          (entry.kind === "tab-redeemed" ? redeemed : claims).push(entry);
        }
        cursor = page.next_cursor ?? undefined;
      } while (cursor !== undefined);
      return { claims, redeemed };
    },
  };
}
