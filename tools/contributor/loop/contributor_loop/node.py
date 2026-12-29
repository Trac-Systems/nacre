"""The local node through the `nacre --json` CLI.

Only the existing CLI operations are used, the same ones the training probe
runs: chain head and trials, node sync, jobs status, model info, work
check-local, commit-prepare, commit, reveal, release-status and results.
"""

import json
import subprocess

# The default trial layout (spec 06, Trials) for a schedule the node cannot
# list yet: seal a+1, draw a+4, first a+7, last a+17.
DEFAULT_OFFSETS = {"seal": 1, "draw_height": 4, "first": 7, "last": 17}


class NodeError(RuntimeError):
    def __init__(self, code, message, reply=None):
        super().__init__("%s: %s" % (code, message))
        self.code = code
        self.reply = reply


class Node:
    def __init__(self, binary, data, env=None, timeout=600, runner=subprocess.run):
        self.binary = binary
        self.data = data
        self.env = env
        self.timeout = timeout
        self.runner = runner

    def call(self, *args, timeout=None):
        command = [self.binary, "--json", "--data", self.data, *[str(a) for a in args]]
        try:
            done = self.runner(command, capture_output=True, env=self.env,
                               timeout=timeout or self.timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise NodeError("timeout", "nacre %s did not answer in time" % " ".join(map(str, args[:2])))
        text = done.stdout.decode(errors="replace").strip()
        try:
            reply = json.loads(text.splitlines()[-1] if text else "")
        except (ValueError, IndexError):
            raise NodeError("no-reply", "nacre %s exited %d without a JSON reply" % (
                " ".join(map(str, args[:2])), done.returncode))
        if not reply.get("ok"):
            error = reply.get("error") or {}
            raise NodeError(error.get("code", "error"), error.get("message", ""), reply)
        return reply.get("data")

    @staticmethod
    def ref(kind, ident, size):
        return json.dumps({"type": kind, "id": ident, "bytes": str(size)}, separators=(",", ":"))

    def head(self):
        return self.call("chain", "head")

    def sync(self):
        return self.call("node", "sync")

    def model(self):
        return self.call("model", "info", "--source", "head")

    def trials(self):
        items, cursor = [], None
        for _ in range(64):
            args = ["chain", "trials", "--source", "head"]
            if cursor:
                args += ["--cursor", cursor]
            page = self.call(*args) or {}
            items.extend(page.get("items", []))
            cursor = page.get("next_cursor")
            if not cursor:
                break
        return items

    def job(self, job_id):
        return self.call("jobs", "status", "--job-id", job_id)

    def check_local(self, payload_ref):
        return self.call("work", "check-local", "--source", "head", "--payload", payload_ref)

    def commit_prepare(self, payload_ref, sign=False):
        """With sign the node's installed automation session signs the core."""
        args = ["work", "commit-prepare", "--payload", payload_ref]
        if sign:
            args.append("--sign")
        return self.call(*args)

    def commit(self, commit_ref, budget, prepared, authority):
        return self.call("work", "commit", "--commit", commit_ref, "--budget", budget,
                         "--prepared", prepared, "--authority", authority)

    def reveal(self, opening_ref, payload_ref, budget):
        return self.call("work", "reveal", "--opening", opening_ref, "--payload", payload_ref,
                         "--budget", budget)

    def reveal_commit(self, commit, budget):
        """The node builds the opening of COMMIT from its own archive and signs it."""
        return self.call("work", "reveal", "--commit", commit, "--budget", budget)

    def release_status(self, commit):
        return self.call("work", "release-status", commit, "--source", "head")

    def results(self, commit):
        items, cursor = [], None
        for _ in range(64):
            args = ["work", "results", commit]
            if cursor:
                args += ["--cursor", cursor]
            page = self.call(*args) or {}
            items.extend(page.get("items", []))
            cursor = page.get("next_cursor")
            if not cursor:
                break
        return items


def number(value):
    """A CLI number: N fields are decimal strings, U fields integers."""
    if isinstance(value, bool):
        raise ValueError("not a number")
    return int(value)


def offsets(deadlines):
    """The trial layout relative to its start, from the node's live schedule."""
    for deadline in deadlines:
        try:
            start = number(deadline["start"])
            return {name: number(deadline[name]) - start for name in DEFAULT_OFFSETS}
        except (KeyError, TypeError, ValueError):
            continue
    return dict(DEFAULT_OFFSETS)
