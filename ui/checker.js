// The caller supplies its scoped local operation transport.
export function checker(call) {
  const head = { head: true };

  return {
    backends: () => call("compute/scorer-backends", {}),
    benchmark: (backend, source = head) => call("compute/benchmark", { source, backend }),
    budget: (source = head) => call("compute/budget", { source }),
    block: (source = head, check) =>
      call("verify/block", check === undefined ? { source } : { source, check }),
    edit: (commit, source = head) => call("verify/edit", { commit, source }),
    modelHash: (source = head) => call("verify/model-hash", { source }),
    status: (job_id) => call("jobs/status", { job_id }),
    page: (job_id, cursor) =>
      call("jobs/page", cursor === undefined ? { job_id } : { job_id, cursor }),
    read: (id, offset, length) => call("jobs/read", { id, offset, length }),
    cancel: (job_id) => call("jobs/cancel", { job_id }),
  };
}
