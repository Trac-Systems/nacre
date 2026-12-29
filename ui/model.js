// The caller supplies its scoped local operation transport.
export function model(call) {
  const head = { head: true };

  return {
    pull: (source = head) => call("model/pull", { source }),
    verify: (source = head) => call("model/verify", { source }),
    update: (to = head) => call("model/update", { to }),
    follow: (policy = head) => call("model/follow", policy),
    preview: (options) => call("model/slices-preview", { export: options }),
    export: (options) => call("model/export", { export: options }),
    verifyFile: (index, path) => call("verify/export-file", { index, path }),
    page: (job_id, pagination = {}) => call("jobs/page", { ...pagination, job_id }),
    status: (job_id) => call("jobs/status", { job_id }),
    cancel: (job_id) => call("jobs/cancel", { job_id }),
  };
}
