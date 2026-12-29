// The caller supplies its scoped local operation transport.
export function network(call) {
  return {
    status: () => call("node/status", {}),
  };
}
