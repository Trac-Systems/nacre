"""A disposable one-node test network for end-to-end loop tests.

It follows the training probe: the pinned test genesis, a scratch HOME with
the CLI selection and grant, the sidecar bundle pointed at a loopback
HyperDHT seed, and `nacre mining run` as the producer and training host.
Run it only inside the loopback sandbox; nothing here starts a sandbox:

  NACRE_BIN=$PWD/target/debug/nacre NACRE_TEXT_TOKENIZER_DIR=... NACRE_TEST_SIDECAR_DEPS=... \\
  NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f tools/macos-loopback-only.sb python -I -m unittest ...
"""

import json
import os
import shutil
import subprocess
import tempfile
import time

REPO = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
REQUIRED = ("NACRE_BIN", "NACRE_TEXT_TOKENIZER_DIR", "NACRE_TEST_SIDECAR_DEPS")
# The genesis test-only producer account (seeds 05.. and 06..).
PAYOUT = "96813a8cd4de6af881817b43a1c6267da38cacb944f948f32ee970e6be53336f"


def available():
    return all(os.environ.get(key) for key in REQUIRED) and os.environ.get("NACRE_TEST_OUTBOUND_SANDBOX") == "1"


def private_write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)


class Net:
    def __init__(self, principal, operations):
        self.source = os.environ["NACRE_BIN"]
        self.tokenizer = os.environ["NACRE_TEXT_TOKENIZER_DIR"]
        self.deps = os.environ["NACRE_TEST_SIDECAR_DEPS"]
        self.principal = principal
        self.operations = operations
        # A short path: the sidecar socket path has a length limit.
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="nvl-", dir="/tmp"))
        self.install = os.path.join(self.root, "install")
        self.home = os.path.join(self.root, "h")
        self.data = os.path.join(self.root, "d")
        self.export = os.path.join(self.root, "export")
        self.processes = []

    @property
    def nacre(self):
        return os.path.join(self.install, "nacre")

    @property
    def config(self):
        return os.path.join(self.home, ".nacre")

    def prepare(self, payout=PAYOUT):
        os.makedirs(self.install)
        subprocess.run(["cp", "-c", self.source, self.nacre], check=True)
        bundle = os.path.join(self.install, "sidecar")
        os.mkdir(bundle, 0o700)
        os.symlink(os.path.join(self.deps, "node_modules"), os.path.join(bundle, "node_modules"))
        bare = os.path.realpath(os.path.join(self.deps, "node_modules", "bare-runtime-darwin-arm64", "bin", "bare"))
        os.symlink(bare, os.path.join(bundle, "real-bare"))
        for name in ("main.js", "package.json"):
            shutil.copy(os.path.join(REPO, "sidecar", name), bundle)
        shutil.copy(os.path.join(REPO, "tools", "training-probe", "seed.mjs"), bundle)
        for name in ("src", "vendor"):
            shutil.copytree(os.path.join(REPO, "sidecar", name), os.path.join(bundle, name))
        command = ["/usr/bin/python3", "-I", os.path.join(REPO, "tools", "training-probe", "prepare_node.py"),
                   "--repo", REPO, "--tokenizer", self.tokenizer, "--home", self.home, "--data", self.data,
                   "--principal", self.principal, "--operations", ",".join(self.operations)]
        if payout:
            command += ["--payout", payout]
        done = subprocess.run(command, check=True, capture_output=True, text=True)
        self.info = json.loads(done.stdout)
        os.mkdir(self.export, 0o700)
        approvals = os.path.join(self.config, "approvals.json")
        with open(approvals) as handle:
            value = json.load(handle)
        value["export"] = self.export
        private_write(approvals, json.dumps(value).encode())
        os.mkdir(os.path.join(self.data, "training"), 0o700)
        return self.info

    def provision_training_session(self):
        target = os.path.join(os.path.dirname(self.source), "deps")
        test = "local::daemon::tests::training::provision_edit_capacity_test_session"
        binaries = [os.path.join(target, name) for name in os.listdir(target)
                    if name.startswith("nacre-") and name[6:].isalnum()]
        for executable in sorted(binaries, key=os.path.getmtime, reverse=True):
            if not os.access(executable, os.X_OK):
                continue
            listing = subprocess.run([executable, "--list", "--exact", test], env=self.env(),
                                     capture_output=True, timeout=30)
            if listing.returncode != 0 or test.encode() not in listing.stdout:
                continue
            env = self.env({"NACRE_CAPACITY_TEST_DATA": self.data})
            subprocess.run([executable, "--ignored", "--exact", test], env=env, check=True, timeout=900)
            return
        raise RuntimeError("build the nacre unit tests before running the live capacity fixture")

    def seed(self):
        bundle = os.path.join(self.install, "sidecar")
        ready = os.path.join(bundle, "seed-ready.json")
        env = {"NACRE_OPS_STORES": json.dumps([os.path.join(self.data, "sidecar")]), "PATH": "/usr/bin:/bin"}
        with open(os.path.join(self.root, "seed.out"), "w") as out, \
                open(os.path.join(self.root, "seed.err"), "w") as err:
            seed = subprocess.Popen([os.path.join(bundle, "real-bare"), os.path.join(bundle, "seed.mjs")], env=env,
                                    stdin=subprocess.PIPE, stdout=out, stderr=err)
        self.processes.append(seed)
        deadline = time.monotonic() + 60
        while not os.path.exists(ready):
            if seed.poll() is not None or time.monotonic() > deadline:
                with open(os.path.join(self.root, "seed.err")) as handle:
                    raise RuntimeError("seed did not start: " + handle.read())
            time.sleep(0.2)
        with open(ready) as handle:
            _, endpoints = json.load(handle)
        if not endpoints or not all(item.startswith("127.0.0.1:") for item in endpoints):
            raise RuntimeError("the seed is not on loopback")
        shim = ("#!/bin/sh\nNACRE_SIDECAR_BOOTSTRAP='%s'\nNACRE_SIDECAR_LOCAL_ONLY=1\n"
                "export NACRE_SIDECAR_BOOTSTRAP NACRE_SIDECAR_LOCAL_ONLY\n"
                "exec \"${0%%/*}/real-bare\" \"$@\"\n") % ",".join(endpoints)
        path = os.path.join(bundle, "bare")
        private_write(path, shim.encode())
        os.chmod(path, 0o700)

    def env(self, extra=None):
        env = {"HOME": self.home, "TMPDIR": self.home, "PATH": "/usr/bin:/bin", "NACRE_SCORE_BACKEND": "cpu",
               "NACRE_TEST_OUTBOUND_SANDBOX": os.environ.get("NACRE_TEST_OUTBOUND_SANDBOX", "")}
        env.update(extra or {})
        return env

    def start(self, mining=True, name="node"):
        out = os.path.join(self.root, name + ".out")
        command = ([self.nacre, "--json", "mining", "run", "--data", self.data, "--payout", PAYOUT] if mining
                   else [self.nacre, "--json", "node", "start", "--data", self.data])
        with open(out, "w") as stdout, open(os.path.join(self.root, name + ".err"), "w") as stderr:
            node = subprocess.Popen(command, env=self.env(), cwd=self.home, stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr)
        self.processes.append(node)
        deadline = time.monotonic() + 240
        while not os.path.getsize(out):
            if node.poll() is not None or time.monotonic() > deadline:
                with open(os.path.join(self.root, name + ".err")) as handle:
                    raise RuntimeError("node did not start: " + handle.read()[-3000:])
            time.sleep(0.5)
        with open(out) as handle:
            return handle.readline()

    def cli(self, *args, stdin=None, timeout=600):
        done = subprocess.run([self.nacre, "--json", "--data", self.data, *args], env=self.env(), cwd="/tmp",
                              input=stdin, capture_output=True, timeout=timeout)
        text = done.stdout.decode(errors="replace").strip()
        try:
            return json.loads(text.splitlines()[-1])
        except (ValueError, IndexError):
            return {"ok": False, "stderr": done.stderr.decode(errors="replace")[-2000:]}

    def pages(self, *args):
        """Every item of a paged standalone read at one point."""
        items, cursor = [], None
        for _ in range(64):
            reply = self.cli(*args, *(("--cursor", cursor) if cursor else ()))
            if not reply.get("ok"):
                raise RuntimeError("%s failed: %s" % (" ".join(args), reply))
            data = reply["data"]
            items += data["metrics"] if "metrics" in data else data["items"]
            cursor = data.get("next_cursor")
            if not cursor:
                return items
        raise RuntimeError("%s did not finish within 64 pages" % " ".join(args))

    def head(self):
        reply = self.cli("chain", "head")
        return reply.get("data") if reply.get("ok") else None

    def wait_height(self, height, timeout=900):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            head = self.head()
            if head and int(head["height"]) >= height:
                return head
            time.sleep(1)
        raise RuntimeError("the node did not reach height %d" % height)

    def close(self, keep=False):
        stopping = False
        if "node/stop" in self.operations:
            try:
                stopping = self.cli("node", "stop", timeout=120).get("ok") is True
            except Exception:
                pass
        for process in reversed(self.processes):
            deadline = time.monotonic() + 60
            if stopping and process.args and str(process.args[0]).endswith("nacre"):
                while process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.5)
            if process.poll() is None:
                if process.stdin:
                    process.stdin.close()
                process.terminate()
                try:
                    process.wait(20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        if not keep:
            shutil.rmtree(self.root, ignore_errors=True)
