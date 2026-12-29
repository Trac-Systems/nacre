"""A private one-node test network from the pinned tiny test genesis
(tools/training-probe pattern): data root, scratch HOME, sidecar bundle, the
loopback HyperDHT seed and `nacre node start`.

Run only inside the loopback sandbox; this module starts no sandbox itself
(a nested sandbox-exec is refused):
  NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f .../macos-loopback-only.sb python -m unittest ...

Environment: NACRE_BIN (shipping nacre binary), NACRE_TEXT_TOKENIZER_DIR, NACRE_TEST_SIDECAR_DEPS.
"""
import json
import os
import shutil
import subprocess
import tempfile
import time

REPO = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
PRINCIPAL = "trainer-operator"
OPERATIONS = ["chain/head", "jobs/list", "jobs/read", "jobs/status", "model/export", "model/info",
              "node/status", "node/stop", "work/build", "work/check-local"]


def private_write(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)


class Devnet:
    def __init__(self):
        self.nacre_src = os.environ["NACRE_BIN"]
        self.tokenizer = os.environ["NACRE_TEXT_TOKENIZER_DIR"]
        self.deps = os.environ["NACRE_TEST_SIDECAR_DEPS"]
        # A short path: the sidecar socket path has a length limit.
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="nct-", dir="/tmp"))
        self.install = os.path.join(self.root, "install")
        self.home = os.path.join(self.root, "h")
        self.data = os.path.join(self.root, "d")
        self.export = os.path.join(self.root, "export")
        self.processes = []

    @property
    def nacre(self):
        return os.path.join(self.install, "nacre")

    def prepare(self):
        os.makedirs(self.install)
        subprocess.run(["cp", "-c", self.nacre_src, self.nacre], check=True)
        bundle = os.path.join(self.install, "sidecar")
        os.mkdir(bundle, 0o700)
        os.symlink(os.path.join(self.deps, "node_modules"), os.path.join(bundle, "node_modules"))
        real_bare = os.path.realpath(os.path.join(self.deps, "node_modules", "bare-runtime-darwin-arm64", "bin",
                                                  "bare"))
        os.symlink(real_bare, os.path.join(bundle, "real-bare"))
        for name in ("main.js", "package.json"):
            shutil.copy(os.path.join(REPO, "sidecar", name), bundle)
        shutil.copy(os.path.join(REPO, "tools", "training-probe", "seed.mjs"), bundle)
        for name in ("src", "vendor"):
            shutil.copytree(os.path.join(REPO, "sidecar", name), os.path.join(bundle, name))
        out = subprocess.run(
            ["python3", "-I", os.path.join(REPO, "tools", "training-probe", "prepare_node.py"), "--repo", REPO,
             "--tokenizer", self.tokenizer, "--home", self.home, "--data", self.data, "--principal", PRINCIPAL,
             "--operations", ",".join(OPERATIONS)], check=True, capture_output=True, text=True)
        self.info = json.loads(out.stdout)
        os.mkdir(self.export, 0o700)
        approvals = os.path.join(self.home, ".nacre", "approvals.json")
        value = json.load(open(approvals))
        value["export"] = self.export
        private_write(approvals, json.dumps(value).encode())
        os.mkdir(os.path.join(self.data, "training"), 0o700)
        grant = {"principal": PRINCIPAL, "network": self.info["network"], "fork": 0, "account": [0x83] * 32,
                 "work": [0x81] * 32, "filing": [0x82] * 32, "requests": 200, "expiry": 1000, "fees": 0,
                 "device_millis": 600000, "opening_millis": 60000}
        private_write(os.path.join(self.data, "training", "policy.json"),
                      json.dumps({"version": 1, "grants": [grant]}).encode())

    def seed(self):
        bundle = os.path.join(self.install, "sidecar")
        ready = os.path.join(bundle, "seed-ready.json")
        env = {"NACRE_OPS_STORES": json.dumps([os.path.join(self.data, "sidecar")]), "PATH": "/usr/bin:/bin"}
        with open(os.path.join(self.root, "seed.out"), "w") as out, open(os.path.join(self.root, "seed.err"), "w") as err:
            seed = subprocess.Popen([os.path.join(bundle, "real-bare"), os.path.join(bundle, "seed.mjs")], env=env,
                                    stdin=subprocess.PIPE, stdout=out, stderr=err)
        self.processes.append(seed)
        deadline = time.monotonic() + 60
        while not os.path.exists(ready):
            if seed.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("seed did not start: " + open(os.path.join(self.root, "seed.err")).read())
            time.sleep(0.2)
        with open(ready) as f:
            _, endpoints = json.load(f)
        assert endpoints and all(e.startswith("127.0.0.1:") for e in endpoints), endpoints
        shim = ("#!/bin/sh\nNACRE_SIDECAR_BOOTSTRAP='%s'\nNACRE_SIDECAR_LOCAL_ONLY=1\n"
                "export NACRE_SIDECAR_BOOTSTRAP NACRE_SIDECAR_LOCAL_ONLY\n"
                "exec \"${0%%/*}/real-bare\" \"$@\"\n") % ",".join(endpoints)
        path = os.path.join(bundle, "bare")
        private_write(path, shim.encode())
        os.chmod(path, 0o700)

    def env(self):
        env = {"HOME": self.home, "TMPDIR": self.home, "PATH": "/usr/bin:/bin", "NACRE_SCORE_BACKEND": "cpu"}
        if "NACRE_TEST_OUTBOUND_SANDBOX" in os.environ:
            env["NACRE_TEST_OUTBOUND_SANDBOX"] = os.environ["NACRE_TEST_OUTBOUND_SANDBOX"]
        return env

    def start(self):
        out = os.path.join(self.root, "start.out")
        with open(out, "w") as stdout, open(os.path.join(self.root, "start.err"), "w") as stderr:
            node = subprocess.Popen([self.nacre, "--json", "node", "start", "--data", self.data], env=self.env(),
                                    cwd=self.home, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
        self.processes.append(node)
        deadline = time.monotonic() + 180
        while not os.path.getsize(out):
            if node.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("node did not start: " + open(os.path.join(self.root, "start.err")).read()[-2000:])
            time.sleep(0.5)
        with open(out) as f:
            return f.readline()

    def cli(self, *args):
        run = subprocess.run([self.nacre, "--json", "--data", self.data] + list(args), env=self.env(),
                             cwd="/tmp", capture_output=True, text=True)
        return json.loads(run.stdout) if run.stdout.strip() else {"stderr": run.stderr}

    def trainer_args(self):
        return ["--node", self.data, "--nacre", self.nacre, "--home", self.home]

    def close(self, keep=False):
        try:
            self.cli("node", "stop")
        except Exception:
            pass
        for p in reversed(self.processes):
            deadline = time.monotonic() + 60
            if p.args and str(p.args[0]).endswith("nacre"):
                while p.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.5)
            if p.poll() is None:
                if p.stdin:
                    p.stdin.close()
                p.terminate()
                try:
                    p.wait(20)
                except subprocess.TimeoutExpired:
                    p.kill()
        if not keep:
            shutil.rmtree(self.root, ignore_errors=True)
