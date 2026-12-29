"""The release gate script ci/agenthub.sh with stub python, cargo and uname.

The stubs log every call. Helper commands print passing status lines unless the test gives
`<command>.out` and `<command>.code`; `summary`, `redact` and `digest` run the real helper.
"""

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ci/agenthub.sh"
SECRET = "Q" * 20 + "w" * 23  # 43 base64url characters, the shape of every Nacre credential

STUB_PYTHON = r"""#!/usr/bin/env bash
set -u
script=$3
shift 3
echo "python${STUB_WRAPPED:+ (wrapped)} ${script#$STUB_REPO/} $*" >> "$STUB/calls.log"
case $script in
*/ci/agenthub.py)
    command=$1
    case $command in summary | redact | digest) exec "$REAL_PYTHON" -I -B "$script" "$@" ;; esac
    if [ -f "$STUB/$command.out" ]; then
        cat "$STUB/$command.out"
    else
        case $command in
        preflight) printf 'status=pass check=%s\n' tree versions sidecar-lock randomx-pin
                   echo "status=not run check=release-tag" ;;
        compare) echo "status=pass check=reproducible" ;;
        verify-artifact) printf 'status=pass check=%s\n' name image payload locked-modules receipt \
                             contents runtime weights licenses third-party-licenses
                         printf 'status=%s check=size\n' "${STUB_SIZE_STATUS:-pass}"
                         [ "${STUB_SIZE_STATUS:-pass}" = pass ] || exit 1 ;;
        provenance) echo "status=pass check=provenance-statement" ;;
        verify-provenance) echo "status=pass check=provenance"; echo "status=not run check=attestation" ;;
        sandbox-probe) echo "status=pass check=sandbox" ;;
        esac
    fi
    exit "$(cat "$STUB/$command.code" 2>/dev/null || echo 0)"
    ;;
*/packaging/bundle.py)
    [ -f "$STUB/build.code" ] && exit "$(cat "$STUB/build.code")"
    out=""
    while [ $# -gt 0 ]; do
        [ "$1" = --out-dir ] && out=$2
        shift
    done
    [ -f "$STUB/build.empty" ] && exit 0
    printf 'artifact' > "$out/$STUB_ASSET"
    echo '{}' > "$out/$STUB_ASSET.json"
    ;;
esac
"""

STUB_CARGO = r"""#!/usr/bin/env bash
echo "cargo${STUB_WRAPPED:+ (wrapped)} cwd=$PWD $*" >> "$STUB/calls.log"
case " $* " in
*" --no-run "*) ;;
*" known_answers "*)
    printf '%s\n' 'full and light hashes matched all 6 known answers' \
        'test full_and_light_match_known_answers ... ok' \
        'test matches_every_nacre_known_answer_and_differs_from_stock ... ok' ;;
*" nacre-export "*)
    for name in tests::production_dense_and_mtp_width_projection \
        tests::heterogeneous_f32_roundtrip_preserves_all_bits_and_true_geometry \
        tests::bridge::format_two_heterogeneous_growth_incremental_export_and_verified_restore; do
        echo "test $name ... ok"
    done ;;
*" fresh_install::fresh_install "*)
    echo "fresh_install: one step"
    echo "thread panicked: http://127.0.0.1:1/#ticket=$STUB_SECRET and bootstrap $STUB_SECRET" >&2
    echo "test result: ok. 1 passed" ;;
esac
"""

STUB_UNAME = r"""#!/usr/bin/env bash
case $1 in -s) echo "$STUB_UNAME_S" ;; -m) echo "$STUB_UNAME_M" ;; *) echo "$STUB_UNAME_S" ;; esac
"""


class ScriptTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.stub = self.scratch / "stub"
        (self.stub / "bin").mkdir(parents=True)
        for name, body in (("python", STUB_PYTHON), ("cargo", STUB_CARGO), ("bin/uname", STUB_UNAME)):
            path = self.stub / name
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        self.work = self.scratch / "work"
        self.tokenizer = self.scratch / "tokenizer"
        self.tokenizer.mkdir()
        self.env = {
            "PATH": f"{self.stub / 'bin'}:{os.environ['PATH']}", "HOME": str(self.scratch),
            "STUB": str(self.stub), "STUB_REPO": str(ROOT), "REAL_PYTHON": sys.executable,
            "STUB_SECRET": SECRET, "STUB_UNAME_S": "Darwin", "STUB_UNAME_M": "arm64",
            "AGENTHUB_PYTHON": str(self.stub / "python"), "CARGO": str(self.stub / "cargo"),
            "AGENTHUB_WORK": str(self.work), "AGENTHUB_SANDBOX": "env STUB_WRAPPED=1",
            "NACRE_TEXT_TOKENIZER_DIR": str(self.tokenizer),
        }

    def run_script(self, *args, cwd=None, **env):
        return subprocess.run(["bash", str(SCRIPT), *args], cwd=cwd or self.scratch, capture_output=True,
                              text=True, env={**self.env, **env}, timeout=120)

    def source(self, commands, **env):
        return subprocess.run(["bash", "-c", f'source "{SCRIPT}"; {commands}'], cwd=self.scratch,
                              capture_output=True, text=True, env={**self.env, **env}, timeout=60)

    def calls(self):
        path = self.stub / "calls.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def stub_helper(self, command, out="", code=0):
        (self.stub / f"{command}.out").write_text(out, encoding="utf-8")
        (self.stub / f"{command}.code").write_text(str(code), encoding="utf-8")

    def dist(self, platform="darwin-arm64", body=b"artifact", name=None):
        dist = self.scratch / f"dist-{platform}-{hashlib.sha256(body).hexdigest()[:8]}"
        dist.mkdir(exist_ok=True)
        (dist / (name or f"nacre-{platform}")).write_bytes(body)
        return dist

    @staticmethod
    def summary(result):
        return json.loads(result.stdout.strip().splitlines()[-1])

    def test_a_passing_check_run_reports_every_check(self):
        result = self.run_script("check", "darwin-arm64", str(self.dist()))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        summary = self.summary(result)
        self.assertEqual((summary["failed"], summary["missing"]), (0, []))
        self.assertEqual(summary["checks"]["fresh-install"], "pass")

    def test_the_configured_wrapper_is_always_applied(self):
        # A probe that passes unwrapped does not drop the wrapper.
        result = self.source('results=$STUB/r; : > "$results"; sandbox_prefix; echo "[${sandbox[*]}]"')
        self.assertEqual(result.stdout.strip().splitlines()[-1], "[env STUB_WRAPPED=1]", result.stderr)
        self.assertIn("python (wrapped) ci/agenthub.py sandbox-probe", self.calls())
        self.assertNotIn("python ci/agenthub.py sandbox-probe", self.calls())
        linux = {"STUB_UNAME_S": "Linux", "STUB_UNAME_M": "x86_64", "AGENTHUB_SANDBOX": ""}
        result = self.source('results=$STUB/r; : > "$results"; sandbox_prefix && echo yes || echo no', **linux)
        self.assertEqual(result.stdout.strip(), "no")
        result = self.source('results=$STUB/r; : > "$results"; sandbox_prefix && echo yes || echo no',
                             AGENTHUB_CONFINED="1", **linux)
        self.assertEqual(result.stdout.strip().splitlines()[-1], "yes")
        self.assertIn("python ci/agenthub.py sandbox-probe --confined", self.calls())
        result = self.source('results=$STUB/r; : > "$results"; sandbox_prefix; echo "${sandbox[*]}"',
                             AGENTHUB_SANDBOX="")
        self.assertIn("sandbox-exec -f", result.stdout)

    def test_a_crashed_helper_fails_the_run(self):
        # A helper that dies without a status line, and a skipped build, fail the run.
        self.stub_helper("verify-artifact", "Traceback (most recent call last):\n", code=1)
        result = self.run_script("check", "darwin-arm64", str(self.dist()))
        self.assertEqual(result.returncode, 1)
        self.assertIn("status=fail check=helper-verify-artifact", result.stdout)
        summary = self.summary(result)
        self.assertIn("name", summary["missing"])
        self.stub_helper("verify-artifact")
        (self.stub / "verify-artifact.out").unlink()
        self.stub_helper("preflight", "", code=1)
        result = self.run_script("linux-x64")
        self.assertEqual(result.returncode, 1)
        summary = self.summary(result)
        self.assertEqual(summary["checks"]["helper-preflight"], "fail")
        self.assertIn("build-a", summary["missing"])
        self.assertFalse(any("bundle.py" in call for call in self.calls()))

    def test_a_rejected_executable_never_runs(self):
        # A failed provenance or image check skips everything that runs the artifact.
        for helper, out in (("verify-provenance", "status=fail check=provenance\n"),
                            ("verify-artifact", "status=fail check=image\n")):
            with self.subTest(helper=helper):
                (self.stub / "calls.log").unlink(missing_ok=True)
                self.stub_helper(helper, out, code=1)
                result = self.run_script("check", "darwin-arm64", str(self.dist()))
                self.assertEqual(result.returncode, 1)
                self.assertFalse(any(call.startswith("cargo") for call in self.calls()), self.calls())
                self.assertIn("status=not run check=fresh-install detail=the gate does not run an artifact that failed",
                              result.stdout)
                (self.stub / f"{helper}.out").unlink()
                (self.stub / f"{helper}.code").unlink()
        # A failed license term still lets the gate run the artifact it proved.
        self.stub_helper("verify-artifact", "status=fail check=third-party-licenses\n", code=1)
        result = self.run_script("check", "darwin-arm64", str(self.dist()))
        self.assertEqual(result.returncode, 1)
        self.assertTrue(any("fresh_install::fresh_install" in call for call in self.calls()))

    def test_a_failed_size_term_allows_reproduction_and_runtime_checks(self):
        result = self.run_script("darwin-arm64", STUB_ASSET="nacre-darwin-arm64", STUB_SIZE_STATUS="fail")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        builds = [call for call in self.calls() if "packaging/bundle.py build" in call]
        self.assertEqual(len(builds), 2)
        for build in builds:
            self.assertIn("--defer-size-check", build.split())
        summary = self.summary(result)
        self.assertEqual((summary["failed"], summary["missing"]), (1, []))
        self.assertEqual(summary["checks"]["size"], "fail")
        for name in ("build-a", "build-b", "reproducible", "work-modes", "manifest-2", "fresh-install"):
            self.assertEqual(summary["checks"][name], "pass", name)

    def test_a_check_run_has_the_preflight_and_release_tag(self):
        # The checking host runs the preflight, with the tag check in release mode.
        result = self.run_script("check", "linux-x64", str(self.dist("linux-x64")), AGENTHUB_RELEASE="1")
        self.assertIn("python ci/agenthub.py preflight --platform linux-x64 --release", self.calls())
        self.assertIn("tree", self.summary(result)["checks"])
        self.assertEqual(result.returncode, 3, "foreign runtime and release checks are not run")

    def test_the_summary_names_the_checked_artifact(self):
        # The default dist holds an older build; the summary hashes the one checked.
        default = self.work / "linux-x64/dist"
        default.mkdir(parents=True)
        (default / "nacre-linux-x64").write_bytes(b"old build")
        dist = self.dist("linux-x64", b"new build")
        summary = self.summary(self.run_script("check", "linux-x64", str(dist)))
        self.assertEqual(summary["sha256"], hashlib.sha256(b"new build").hexdigest())
        self.assertEqual(summary["path"], str(dist.resolve() / "nacre-linux-x64"))
        record = json.loads((dist / "nacre-linux-x64.results-check.json").read_text(encoding="utf-8"))
        self.assertEqual(record["sha256"], summary["sha256"])
        empty = self.scratch / "empty"
        empty.mkdir()
        summary = self.summary(self.run_script("check", "linux-x64", str(empty)))
        self.assertNotIn("sha256", summary)
        self.assertNotIn("artifact", summary)

    def test_build_slot_errors_fail_before_the_comparison(self):
        # A slot that cannot be cleared, or a build that leaves no artifact, fails.
        slot = self.work / "linux-x64/a"
        slot.mkdir(parents=True)
        (slot / "nacre-linux-x64").write_bytes(b"earlier binary")
        slot.chmod(stat.S_IRUSR | stat.S_IXUSR)
        self.addCleanup(slot.chmod, stat.S_IRWXU)
        result = self.run_script("linux-x64", STUB_ASSET="nacre-linux-x64")
        self.assertEqual(result.returncode, 1)
        self.assertIn("status=fail check=build-a detail=cannot clear", result.stdout)
        self.assertFalse(any("compare" in call for call in self.calls()))
        slot.chmod(stat.S_IRWXU)
        (self.stub / "build.empty").write_text("")
        result = self.run_script("linux-x64", STUB_ASSET="nacre-linux-x64")
        self.assertEqual(result.returncode, 1)
        self.assertIn("status=fail check=build-a detail=cannot move the build", result.stdout)
        self.assertFalse(any("compare" in call for call in self.calls()))
        (self.stub / "build.empty").unlink()
        result = self.run_script("linux-x64", STUB_ASSET="nacre-linux-x64")
        self.assertIn("status=pass check=build-b", result.stdout)
        builds = [call for call in self.calls() if "packaging/bundle.py build" in call]
        self.assertTrue(all("--node-modules " in call and "--source-revision " in call for call in builds), builds)

    def test_tests_run_from_the_scripts_checkout(self):
        # Invoked from another directory, every test command runs in this checkout.
        elsewhere = self.scratch / "other-worktree"
        elsewhere.mkdir()
        result = self.run_script("check", "darwin-arm64", str(self.dist()), cwd=elsewhere)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        cargo = [call for call in self.calls() if call.startswith("cargo")]
        self.assertEqual(len(cargo), 4, cargo)
        self.assertTrue(all(f"cwd={ROOT} " in call for call in cargo), cargo)

    def test_release_forwards_only_the_archive_and_dists(self):
        # A dry-run flag given to the public command is a dist path to the helper.
        self.run_script("release", "--source-archive", "a.tgz", "--allow-missing", "dist")
        release = [call for call in self.calls() if "agenthub.py release" in call]
        self.assertEqual(release, [f"python ci/agenthub.py release --out {self.work}/release/agenthub.json "
                                   "--source-archive a.tgz -- --allow-missing dist"])
        self.run_script("release", "--source-archive", "a.tgz", "dist", AGENTHUB_RELEASE="1")
        self.assertIn("--source-archive a.tgz --release -- dist", self.calls()[-1])

    def test_the_install_log_is_redacted(self):
        # Panic output with a ticket and a bootstrap value is masked before it is written.
        result = self.run_script("check", "darwin-arm64", str(self.dist()))
        self.assertEqual(result.returncode, 0, result.stdout)
        log = (self.work / "darwin-arm64/fresh-install.log").read_text(encoding="utf-8")
        self.assertNotIn(SECRET, log)
        self.assertIn("#ticket=[redacted] and bootstrap [redacted]", log)
        self.assertIn("cargo (wrapped)", "\n".join(self.calls()))


if __name__ == "__main__":
    unittest.main()
