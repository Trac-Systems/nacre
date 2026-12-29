// The caller supplies its scoped local operation transport.
export function wallet(call) {
  const head = { head: true };
  const resolve = (name, source = head) => call("wallet/resolve", { name, source });
  const paymentRequest = (payment) => call("wallet/payment-request", { payment });

  return {
    accounts: (page = {}) => call("wallet/accounts", page),
    watchAdd: (account, label) => call("wallet/watch-add", { account, label }),
    watchRemove: (account) => call("wallet/watch-remove", { account }),
    receive: (account) => call("wallet/receive", { account }),
    balance: (account, asset, source = head) => call("wallet/balance", { account, asset, source }),
    history: (account, page = {}) => call("wallet/history", { ...page, account }),
    earnings: (account, page = {}) => call("wallet/earnings", { ...page, account }),
    resolve,
    paymentRequest,

    async namedPaymentRequest(name, payment, confirm) {
      const shown = await resolve(name);
      const fixed = { ...payment, to: shown.account };
      if (!await confirm({ ...fixed }, shown.address)) {
        throw Object.assign(new Error("Payment confirmation declined"), { code: "cancelled" });
      }

      const current = await resolve(name);
      if (current.account !== fixed.to || current.address !== shown.address) {
        throw Object.assign(new Error("The name's receiving address changed"), {
          code: "stale-reference",
        });
      }
      return paymentRequest(fixed);
    },
  };
}
