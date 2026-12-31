"""The local node through its CLI only (`nacre --json`): model export, the
staged build and the exact local check. No private store is parsed.

The CLI runs with the operator's HOME (cli.json principal, grants.json,
approvals.json). `model export` writes below the approved export root; the
build input is staged in the node's private training directory, which
`work build` requires (spec 13: the approved `build-<payload>.nbe` under the
inert profile, named by the principal's grant `build_payload`).
"""
import base64
import json
import os
import subprocess
import tempfile
import time

import blake3

from data import Refused, open_input


class NodeError(Exception):
    def __init__(self, message, *, code=None, operation=None, job=None, binding=None, point=None):
        super().__init__(message)
        self.code = code if isinstance(code, str) else None
        self.operation, self.job, self.binding, self.point = operation, job, binding, point

    def details(self):
        return {key: value for key, value in {"node_code": self.code, "operation": self.operation,
                                               "job": self.job, "request_binding": self.binding,
                                               "at": self.point}.items()
                if value is not None}


def b64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Node:
    def __init__(self, data, nacre=None, home=None, wrapper=None, export_root=None):
        self.data = os.path.realpath(data)
        self.nacre = nacre or os.environ.get("NACRE_BIN") or "nacre"
        self.home = home or os.environ.get("NACRE_HOME") or os.environ.get("HOME")
        # Optional command prefix, e.g. the loopback sandbox in tests.
        self.wrapper = wrapper or json.loads(os.environ.get("NACRE_CLI_WRAPPER", "[]"))
        self.export_root = export_root or self._approved("export")

    def _approved(self, role):
        path = os.path.join(self.home, ".nacre", "approvals.json")
        try:
            with open(path) as handle:
                return json.load(handle).get(role)
        except (OSError, ValueError):
            return None

    def principal(self):
        with open(os.path.join(self.home, ".nacre", "cli.json")) as handle:
            return json.load(handle)["principal"]

    def cli(self, *args, check=True):
        env = {"HOME": self.home, "TMPDIR": os.environ.get("NACRE_CLI_TMPDIR", self.home),
               "PATH": "/usr/bin:/bin"}
        for key in ("NACRE_TEST_OUTBOUND_SANDBOX",):
            if key in os.environ:
                env[key] = os.environ[key]
        command = list(self.wrapper) + [self.nacre, "--json", "--data", self.data] + list(args)
        run = subprocess.run(command, env=env, capture_output=True, text=True, cwd="/tmp")
        try:
            reply = json.loads(run.stdout) if run.stdout.strip() else {}
        except ValueError:
            reply = {}
        operation = "/".join(args[:2])
        if check and (run.returncode != 0 or not isinstance(reply, dict) or not reply.get("ok", False)):
            error = reply.get("error") if isinstance(reply, dict) else None
            code = error.get("code") if isinstance(error, dict) else None
            point = error.get("at") if isinstance(error, dict) else None
            raise NodeError(f"nacre {operation} failed", code=code, operation=operation, point=point)
        return reply

    def wait(self, job, timeout=3600):
        start = time.monotonic()
        while True:
            status = self.cli("jobs", "status", "--job-id", job)["data"]
            if status["state"] not in ("queued", "running", "paused"):
                return status
            if time.monotonic() - start > timeout:
                raise NodeError(f"job {job} still {status['state']} after {timeout}s")
            time.sleep(1)

    def read(self, ident, length=1 << 20):
        out, offset = b"", 0
        while True:
            chunk = b64(self.cli("jobs", "read", "--id", ident, "--offset", str(offset), "--length",
                                 str(length))["data"])
            out += chunk
            if len(chunk) < length:
                return out
            offset += len(chunk)

    def artifact(self, status):
        """Descriptor and body of a finished job's artifact."""
        result = status.get("result")
        if not result:
            return None, None
        descriptor = json.loads(self.read(result["id"], 4096))
        body = self.read(descriptor["digest"]) if descriptor.get("digest") else None
        return descriptor, body

    # Model export.
    def export(self, name=None):
        if not self.export_root:
            raise Refused("no approved export root (HOME/.nacre/approvals.json `export`)")
        name = name or f"trainer-export-{int(time.time() * 1000)}"
        _, status = self.checked_job(("model", "export", "--format", "safetensors", "--path", name), None, 3600)
        return os.path.join(self.export_root, name), status

    def head(self):
        return self.cli("chain", "head")["data"]

    def release(self):
        body = self.cli("model", "info", "--source", "head")["data"]
        try:
            release = b64(body)
        except (ValueError, TypeError):
            raise NodeError("model info did not return a checked release") from None
        if len(release) != 82 or release[:2] != b"\x01\x00":
            raise NodeError("model info did not return a checked release")
        return release.hex()

    def export_index(self, status):
        result = status.get("result") or {}
        if not result.get("id"):
            raise NodeError("completed model export has no checked index result")
        try:
            artifact = json.loads(self.read(result["id"], 4096))
        except (ValueError, TypeError):
            raise NodeError("invalid checked export result") from None
        if (not isinstance(artifact, dict) or artifact.get("kind") != "ExportIndex"
                or not isinstance(artifact.get("digest"), str) or not isinstance(artifact.get("at"), dict)):
            raise NodeError("completed model export has no checked index result")
        return artifact["digest"], artifact["at"]

    # Build and exact local check.
    def training_dir(self):
        path = os.path.join(self.data, "training")
        if not os.path.isdir(path):
            raise Refused("the node has no private training directory")
        return path

    def stage_build(self, raw, payload_id, approve):
        training = self.training_dir()
        target = os.path.join(training, f"build-{payload_id.hex()}.nbe")
        policy_path = os.path.join(training, "policy.json")
        with open(policy_path) as handle:
            policy = json.load(handle)
        principal = self.principal()
        grants = [g for g in policy.get("grants", []) if g.get("principal") == principal]
        if not grants:
            raise Refused(f"policy.json has no grant for principal {principal}")
        grant = grants[0]
        if grant.get("build_payload") != list(payload_id) and grant.get("build_payload") != payload_id.hex():
            if not approve:
                raise Refused("the principal's grant does not name this payload as build_payload "
                              "(rerun with --approve-build to set it)")
            grant["build_payload"] = list(payload_id)
            tmp = policy_path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(policy, f)
            os.replace(tmp, policy_path)
        if not os.path.lexists(target):
            fd, path = tempfile.mkstemp(prefix=".build-", dir=training)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(raw)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(path, target)
            finally:
                if os.path.exists(path):
                    os.unlink(path)
        with open_input(target, len(raw), private=True) as (source, size):
            if size != len(raw):
                raise Refused("staged payload differs from the checked length")
            digest = blake3.blake3(derive_key_context="nacre/v1/edit-payload")
            while part := source.read(1 << 20):
                digest.update(part)
            if digest.digest() != payload_id:
                raise Refused("staged payload differs from the checked ID")
        return grant

    def build_and_check(self, raw, payload_id, approve=False, timeout=7200):
        principal = self.principal()
        account = blake3.blake3(principal.encode(), derive_key_context="nacre/local/job-principal/v1").digest()
        # Size the request from the node's remaining work allowance: refuse only
        # when the person's approved requests are used up, and otherwise send
        # the largest count so that the node applies the person's ceiling alone.
        approval = (self.cli("node", "principal", check=False).get("data") or {}).get("work_approval")
        if approval is not None and int(approval.get("requests_remaining", 1)) < 1:
            raise Refused("the approved work requests are used up: the owner raises them in the grant")
        grant = self.stage_build(raw, payload_id, approve)
        agent = {"source": {"head": True}, "profile": "inert", "signals": 0,
                 "budget": {"account": account.hex(), "key_id": 0, "requests": 4294967295,
                            "expiry": str(grant.get("expiry", 0)), "fee_cap": "0", "spend_cap": "0"}}
        binding = {"type": "EditPayload", "id": payload_id.hex(), "bytes": str(len(raw))}
        build, _ = self.checked_job(("work", "build", "--agent", json.dumps(agent)), binding, timeout)
        started = time.monotonic()
        check, status = self.checked_job(("work", "check-local", "--source", "head", "--payload",
                                          json.dumps(binding)), binding, timeout)
        _, body = self.artifact(status)
        verdict = json.loads(body) if body else None
        return {"build_job": build, "check_job": check,
                "state": status["state"], "seconds": time.monotonic() - started, "verdict": verdict,
                "status": status}

    def checked_job(self, args, binding, timeout):
        operation = "/".join(args[:2])
        job = None
        try:
            job = self.cli(*args)["data"]["job_id"]
            status = self.wait(job, timeout)
        except NodeError as error:
            error.binding, error.job = binding, job
            raise
        if status["state"] not in ("complete", "done", "completed"):
            raise NodeError(f"nacre {operation} job ended {status['state']}", code=status.get("error"),
                            operation=operation, job=job, binding=binding, point=status.get("at"))
        return job, status
