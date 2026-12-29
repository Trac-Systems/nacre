// The caller supplies its scoped local operation transport.
export function home(call) {
  const head = { head: true };

  // Keep the original query when sending the opaque continuation. A stale
  // cursor reaches the caller so it can refresh from a new first page.
  function pages(operation, query, limit) {
    const input = {
      ...structuredClone(query),
      ...(limit === undefined ? {} : { limit }),
    };
    return {
      first: () => call(operation, input),
      next: (page) => page.next_cursor === null
        ? null
        : call(operation, { ...input, cursor: page.next_cursor }),
    };
  }

  return {
    blocks: (source = head, limit) => pages("chain/blocks", { source }, limit),
    block: (at) => call("chain/block", { source: { at } }),
    tx: (id) => call("chain/tx", { id }),
    receipts: (at, limit) => pages("chain/receipts", { source: { at } }, limit),
    search: (id, limit) => pages("chain/search", { id }, limit),
    read: (reference, offset, length) => call("jobs/read", { id: reference.id, offset, length }),
  };
}
