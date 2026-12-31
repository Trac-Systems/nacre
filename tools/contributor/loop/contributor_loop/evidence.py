"""Private request evidence bound to the node's durable public receipts."""

import hashlib
import json
import os

from . import store

try:
    import blake3
except ImportError:
    blake3 = None

from . import blake3_py

MAX_REQUEST_BYTES = 16 << 20


def digest(data, context=None):
    if blake3 is not None:
        options = {"derive_key_context": context} if context else {}
        return blake3.blake3(data, **options).hexdigest()
    if context:
        return blake3_py.derive_key_hex(context, data)
    return blake3_py.blake3_hex(data)


def blob_id(content):
    data = content.encode()
    length = len(data)
    prefix = bytearray((1, 0))
    while length >= 128:
        prefix.append((length & 127) | 128)
        length >>= 7
    prefix.append(length)
    return digest(bytes(prefix) + data, "nacre/v1/exam-blob")


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def request_body(job):
    body = job["chat"]
    messages = [{"role": message["role"], "content": message["content"]} for message in body["messages"]]
    result = {"model": body["model"], "stream": False, "messages": messages}
    for key in ("reasoning_effort", "max_tokens", "max_completion_tokens", "seed"):
        if key in body:
            result[key] = body[key]
    return compact(result)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Journal:
    def __init__(self, contributor, env=None, data=None):
        self.data = data
        self.root = os.path.join(contributor, ".teacher-requests")
        environment = os.environ if env is None else env
        account = environment.get("NACRE_NT1_TEST_ACCOUNT_HOME") or environment.get("HOME") or os.path.expanduser("~")
        self.config = os.path.join(os.path.realpath(account), ".nacre")

    def domain(self):
        if self.data is None:
            return None
        info = os.stat(self.data)
        return sha(compact([os.path.realpath(self.data), info.st_dev, info.st_ino]))

    def begin(self, role, job):
        raw = compact({"role": role, "job": job, "domain": self.domain()})
        binding = sha(raw)
        fingerprint = sha(role.encode() + b"\0" + request_body(job))
        file = os.path.join(self.root, fingerprint + ".open")
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        try:
            fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if store.private_read(self.root, (fingerprint + ".open",), 64) != binding.encode():
                return None
        else:
            with os.fdopen(fd, "wb") as handle:
                handle.write(binding.encode())
                handle.flush()
                os.fsync(handle.fileno())
            store._fsync_dir(self.root)
        request = os.path.join(self.root, binding + ".job")
        if not os.path.exists(request):
            store.write_atomic(request, raw)
        return binding, file

    def close(self, ticket, reply=None):
        binding, file = ticket
        if reply is not None:
            raw = compact(reply)
            receipt = sha(raw)
            store.write_atomic(os.path.join(self.root, receipt + ".reply"), raw)
        else:
            receipt = None
        os.unlink(file)
        store._fsync_dir(self.root)
        return [binding, receipt]

    def read(self, ref):
        binding, receipt = ref
        for value in (binding, receipt):
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise ValueError("invalid request evidence reference")
        job = store.private_read(self.root, (binding + ".job",), MAX_REQUEST_BYTES)
        reply = store.private_read(self.root, (receipt + ".reply",), MAX_REQUEST_BYTES)
        if sha(job) != binding or sha(reply) != receipt:
            raise ValueError("request evidence changed")
        return store.decode_json(job), store.decode_json(reply)

    def verify(self, ref, role, model, runs):
        request, reply = self.read(ref)
        job = request["job"]
        run, step = job["run"], job["step"]
        if (request["domain"] != self.domain() or request["role"] != role
                or job["mode"] != "batch" or job["public_provenance"] is not True
                or job["chat"]["model"] != model or reply["model"] != model or type(step) is not int or step < 0):
            raise ValueError("request evidence has the wrong scope")
        if run not in runs:
            runs[run] = self.receipts(run, role, model)
        receipts = runs[run]
        if step >= len(receipts) or receipts[step] != {
                "id": reply["request_id"], "input": list(bytes.fromhex(digest(request_body(job)))),
                "output": list(bytes.fromhex(blob_id(reply["content"])))}:
            raise ValueError("request evidence differs from the node receipt")
        return job, reply

    def receipts(self, run, role, model):
        directory = ("agent-ledger-v1", digest(run.encode()))
        head = store.decode_json(store.private_read(self.config, (*directory, "head.json"), 8192))["Model"]
        steps = head["steps"]
        if head["role"] != role or head["model"] != model or type(steps) is not int or not 1 <= steps <= 256:
            raise ValueError("node run does not match the request")
        receipts, previous = [], None
        while len(receipts) < steps:
            first = len(receipts)
            raw = store.private_read(self.config, (*directory, "%016x.json" % first), 128 << 10)
            segment = store.decode_json(raw)
            items = segment["steps"]
            if (segment["first"] != first or segment["previous"] != previous
                    or not isinstance(items, list) or not 1 <= len(items) <= min(128, steps - first)):
                raise ValueError("node receipt chain is inconsistent")
            previous = list(bytes.fromhex(digest(raw)))
            receipts.extend(items)
        if previous != head["tail"]:
            raise ValueError("node receipt chain changed")
        return receipts
