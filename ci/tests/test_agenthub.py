"""The release gate helper ci/agenthub.py on a disposable git checkout."""

import base64
import contextlib
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


agenthub = load("agenthub_script", ROOT / "ci/agenthub.py")
bundle = agenthub.bundle
test_bundle = load("agenthub_test_bundle", ROOT / "ci/tests/test_bundle.py")

# Minimal executable headers for each declared platform.
HEADERS = {
    "darwin-arm64": b"\xcf\xfa\xed\xfe" + (0x0100000C).to_bytes(4, "little") + bytes(24),
    "linux-arm64": b"\x7fELF\x02\x01\x01" + bytes(11) + (183).to_bytes(2, "little") + bytes(12),
    "linux-x64": b"\x7fELF\x02\x01\x01" + bytes(11) + (62).to_bytes(2, "little") + bytes(12),
    "win32-arm64": b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + (0xAA64).to_bytes(2, "little"),
    "win32-x64": b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0" + (0x8664).to_bytes(2, "little"),
}
# The checks of one gate run, pinned here rather than read from the helper.
PREFLIGHT = ("tree", "versions", "release-tag", "sidecar-lock", "randomx-pin")
BUILDS = ("build-a", "build-b", "reproducible")
ARTIFACT = ("name", "size", "image", "payload", "locked-modules", "receipt", "contents", "runtime", "weights",
            "licenses", "third-party-licenses")
PROVENANCE = ("provenance", "attestation")
RUNTIME = ("sandbox", "work-modes", "manifest-2", "fresh-install")
RELEASE_ONLY = ("release-tag", "attestation")
WINDOWS_VERIFY = ("clean-machine", "size", "image", "manifest", "payload", "version", "inventory", "mcp",
                  "start-status", "dashboard-ticket", "stop")
UNIX = ("darwin-arm64", "linux-arm64", "linux-x64")
PASS_ALL = "".join(f"status=pass check={name}\n" for name in (*PREFLIGHT, *BUILDS, *ARTIFACT, *PROVENANCE, *RUNTIME)
                   if name not in RELEASE_ONLY) + "".join(f"status=not run check={name}\n" for name in RELEASE_ONLY)


def git(root, *args):
    return subprocess.run(["git", "-c", "user.name=nacre-test", "-c", "user.email=nacre-test@example.invalid", *args],
                          cwd=root, check=True, capture_output=True, text=True).stdout.strip()


def npm_tarball(directory):
    """An npm registry tarball: every file of the package below `package/`."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                tar.add(path, arcname="package/" + path.relative_to(directory).as_posix())
    return buffer.getvalue()


def cache_tarball(cache, data):
    """Store data as npm's content cache does and return its integrity string."""
    digest = hashlib.sha512(data).digest()
    path = cache / "content-v2" / "sha512" / digest.hex()[:2] / digest.hex()[2:4] / digest.hex()[4:]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return "sha512-" + base64.b64encode(digest).decode()


def capture(function, *args, **kwargs):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = function(*args, **kwargs)
    return code, out.getvalue()


def statuses(text):
    return agenthub.parse_results(text)


class Release:
    """A committed checkout whose sidecar ships real-looking images for every platform, its
    lock and an npm content cache with the locked tarballs."""

    def __init__(self):
        self.checkout = test_bundle.Checkout()
        self.root = root = self.checkout.root
        self.cache = Path(self.checkout.dir.name + "-cache")
        modules = root / "sidecar/node_modules"
        for platform, header in HEADERS.items():
            suffix = ".exe" if platform.startswith("win32") else ""
            test_bundle.write(modules / f"bare-runtime-{platform}/bin/bare{suffix}", header + b"bare")
            test_bundle.write(modules / f"sodium-native/prebuilds/{platform}/sodium-native.bare", header + b"addon")
        test_bundle.write(modules / "sodium-native/prebuilds/linux-x64-musl/sodium-native.bare", HEADERS["linux-x64"])
        (root / "agenthub.json").write_text((ROOT / "agenthub.json").read_text(encoding="utf-8"), encoding="utf-8")
        (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.0.1"\n', encoding="utf-8")
        (root / ".gitignore").write_text("sidecar/node_modules/\n", encoding="utf-8")
        # The real RandomX notes name the pin.
        (root / "third_party/randomx/NACRE.md").write_text(" ".join((
            agenthub.RANDOMX_RELEASE, agenthub.RANDOMX_COMMIT, agenthub.RANDOMX_SALT,
            agenthub.RANDOMX_ITERATIONS)), encoding="utf-8")
        self.write_lock()
        git(root, "init", "-q", "-b", "main")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "fixture")
        self.revision = git(root, "rev-parse", "HEAD")

    def write_lock(self):
        modules = self.root / "sidecar/node_modules"
        packages = {"": {}}
        for name in ("@hyperswarm/secret-stream", "sodium-native", *(f"bare-runtime-{p}" for p in HEADERS)):
            directory = modules / name
            manifest = json.loads((directory / "package.json").read_text(encoding="utf-8"))
            entry = {"version": manifest["version"], "integrity": cache_tarball(self.cache, npm_tarball(directory)),
                     "resolved": f"https://registry.npmjs.org/{name}/-/x.tgz"}
            if name.startswith("bare-runtime-"):
                os_name, cpu = name[len("bare-runtime-"):].split("-")
                entry.update(optional=True, os=[os_name], cpu=[cpu])
            packages[f"node_modules/{name}"] = entry
        lock = {"name": "fixture", "lockfileVersion": 3, "requires": True, "packages": packages}
        (self.root / "sidecar/package-lock.json").write_text(json.dumps(lock, indent=1), encoding="utf-8")

    def artifact(self, platform, directory, tail=b"", header=None, **options):
        target = agenthub.PLATFORMS[platform]
        blob = bundle.payload(target, self.root, revision=options.pop("revision", self.revision),
                              rustc="rustc 1.99.1\n", **options)
        path = Path(directory) / bundle.asset_name(target)
        path.write_bytes((header or HEADERS[platform]) + b"\0" * 64 + blob + tail)
        return path

    def close(self):
        self.checkout.close()
        shutil.rmtree(self.cache, ignore_errors=True)


class GateTest(unittest.TestCase):
    def setUp(self):
        self.release = Release()
        self.addCleanup(self.release.close)
        self.root = self.release.root
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        # The checkout's own receipt names this toolchain line.
        rustc = "rustc 1.99.1\n"
        original = bundle.receipt
        self.addCleanup(setattr, bundle, "receipt", original)
        bundle.receipt = lambda target, root=bundle.ROOT, **options: original(
            target, root, rustc=options.get("rustc", rustc), revision=options.get("revision"),
            source=options.get("source"))
        environment = patch.dict(os.environ, {"AGENTHUB_NPM_CACHE": str(self.release.cache)})
        environment.start()
        self.addCleanup(environment.stop)

    def staged(self, platform="darwin-arm64"):
        out = Path(tempfile.mkdtemp(dir=self.scratch))
        agenthub.stage_modules(platform, out, root=self.root)
        return out / "node_modules"

    def test_image_formats_name_their_platform(self):
        for platform, header in HEADERS.items():
            self.assertEqual(agenthub.image_format(header + bytes(64)), platform)
        for other in (b"#!/bin/sh\n", b"\xca\xfe\xba\xbe" + bytes(60), b"\x7fELF\x01\x01" + bytes(60)):
            self.assertIsNone(agenthub.image_format(other))

    def test_artifact_checks_pass_for_the_checkouts_payload(self):
        for platform in ("darwin-arm64", "linux-arm64", "linux-x64", "win32-arm64"):
            with self.subTest(platform=platform):
                directory = self.scratch / platform
                directory.mkdir()
                artifact = self.release.artifact(platform, directory)
                code, out = capture(agenthub.verify_artifact, platform, artifact, self.root)
                checks = statuses(out)
                self.assertEqual(code, 0, out)
                self.assertEqual(sorted(checks), sorted(ARTIFACT))
                self.assertEqual(set(checks.values()), {"pass"}, out)
                self.assertIn(f"1 {platform} addons", out)
                self.assertIn("3 shipped packages", out)

    def test_staging_uses_only_the_lock_and_checked_tarballs(self):
        # The working node_modules never feeds the check, and the cache must match the lock.
        modules = self.staged("linux-arm64")
        self.assertEqual((modules / "bare-runtime-linux-arm64/bin/bare").read_bytes(), HEADERS["linux-arm64"] + b"bare")
        self.assertFalse((modules / "bare-runtime-darwin-arm64").exists(), "another platform's optional package")
        self.assertTrue((modules / "sodium-native/.github/workflow.yml").is_file())
        with self.assertRaisesRegex(agenthub.CheckFailed, "is not empty"):
            agenthub.stage_modules("linux-arm64", modules.parent, root=self.root)
        lock = json.loads((self.root / "sidecar/package-lock.json").read_text(encoding="utf-8"))
        integrity = lock["packages"]["node_modules/sodium-native"]["integrity"]
        digest = base64.b64decode(integrity[len("sha512-"):]).hex()
        cached = self.release.cache / "content-v2/sha512" / digest[:2] / digest[2:4] / digest[4:]
        good = cached.read_bytes()
        cached.write_bytes(good[:-1] + bytes([good[-1] ^ 1]))
        with self.assertRaisesRegex(agenthub.CheckFailed, "sodium-native fails its integrity"):
            self.staged()
        cached.unlink()
        with self.assertRaisesRegex(agenthub.CheckFailed, "sodium-native is not in the npm cache"):
            self.staged()
        cached.write_bytes(good)
        (self.root / "sidecar/package.json").write_text('{"type":"module","dependencies":{"x":"1"}}')
        git(self.root, "commit", "-q", "-am", "unsynced")
        with self.assertRaisesRegex(agenthub.CheckFailed, "dependencies differ from package.json"):
            self.staged()

    def test_a_stale_runtime_or_extra_package_in_the_build_input_fails(self):
        # The build read a working node_modules with a stale Bare of the same version and
        # an extra package. The independent staging exposes both.
        working = self.root / "sidecar/node_modules"
        (working / "bare-runtime-darwin-arm64/bin/bare").write_bytes(HEADERS["darwin-arm64"] + b"stale")
        test_bundle.write(working / "planted/package.json", b'{"name":"planted","version":"1.0.0","license":"MIT"}')
        artifact = self.release.artifact("darwin-arm64", self.scratch)
        code, out = capture(agenthub.verify_artifact, "darwin-arm64", artifact, self.root)
        checks = statuses(out)
        self.assertEqual(code, 1)
        self.assertEqual((checks["runtime"], checks["contents"]), ("fail", "fail"), out)
        self.assertIn("the bundled Bare is not the locked runtime", out)
        self.assertRegex(out, r"payload files differ from the checkout, first \[[^]]*planted")

    def test_untracked_or_changed_own_files_fail_the_contents(self):
        # A payload that packed an untracked source file fails against the revision.
        test_bundle.write(self.root / "sidecar/src/untracked.js", b"planted")
        artifact = self.release.artifact("darwin-arm64", self.scratch)
        payload = agenthub.embedded(artifact.read_bytes())
        self.assertIn("sidecar/src/untracked.js", payload["bodies"])
        with self.assertRaisesRegex(agenthub.CheckFailed, r"1 payload files differ.*sidecar/src/untracked\.js"):
            agenthub.check_contents(payload, "aarch64-apple-darwin", self.staged(), self.root)
        (self.root / "sidecar/src/untracked.js").unlink()
        (self.root / "sidecar/src/runtime.js").write_bytes(b"changed")
        changed = agenthub.embedded(self.release.artifact("darwin-arm64", self.scratch).read_bytes())
        with self.assertRaisesRegex(agenthub.CheckFailed, r"sidecar/src/runtime\.js"):
            agenthub.check_contents(changed, "aarch64-apple-darwin", self.staged(), self.root)
        (self.root / "sidecar/package-lock.json").write_bytes(
            (self.root / "sidecar/package-lock.json").read_bytes() + b" ")
        with self.assertRaisesRegex(agenthub.CheckFailed, "BUILD.json dirty is False"):
            agenthub.check_receipt(payload, "aarch64-apple-darwin", self.root)
        git(self.root, "commit", "-q", "-am", "next")
        with self.assertRaisesRegex(agenthub.CheckFailed, "revision"):
            agenthub.check_receipt(payload, "aarch64-apple-darwin", self.root)

    def test_receipt_allows_only_another_build_host(self):
        target = agenthub.PLATFORMS["linux-x64"]
        blob = bundle.payload(target, self.root, revision=self.release.revision,
                              rustc="rustc 1.99.1\nhost: aarch64-unknown-linux-gnu\n")
        payload = agenthub.embedded(HEADERS["linux-x64"] + blob)
        original = bundle.receipt
        for rustc, passes in (("rustc 1.99.1\nhost: x86_64-unknown-linux-gnu\n", True),
                              ("rustc 1.99.2\nhost: aarch64-unknown-linux-gnu\n", False),
                              ("rustc 1.99.1\nhost: aarch64-unknown-linux-gnu\nLLVM version: 99\n", False)):
            with self.subTest(rustc=rustc), patch.object(
                    bundle, "receipt", lambda target, root, rustc=rustc, **options: original(
                        target, root, rustc=rustc, source=options.get("source"))):
                if passes:
                    self.assertIn("built on aarch64-unknown-linux-gnu",
                                  agenthub.check_receipt(payload, target, self.root))
                else:
                    with self.assertRaisesRegex(agenthub.CheckFailed, "BUILD.json rustc"):
                        agenthub.check_receipt(payload, target, self.root)

    def test_runtime_weights_and_system_js_are_refused(self):
        payload = agenthub.embedded(self.release.artifact("linux-arm64", self.scratch).read_bytes())
        modules = self.staged("linux-arm64")
        bodies = payload["bodies"]
        bodies["sidecar/src/tool.js"] = (b"#!/usr/bin/env node\nconsole.log(1)\n", "file")
        with self.assertRaisesRegex(agenthub.CheckFailed, "system JS"):
            agenthub.check_runtime(payload, "linux-arm64", modules)
        del bodies["sidecar/src/tool.js"]
        bodies["sidecar/bare"] = (HEADERS["linux-x64"] + b"bare", "image")
        with self.assertRaisesRegex(agenthub.CheckFailed, "locked runtime"):
            agenthub.check_runtime(payload, "linux-arm64", modules)

    def test_safetensors_headers_are_parsed_whole(self):
        # A long __metadata__ entry before the first tensor, spaces in the header and
        # padding are still weights. A length that overruns the file is not a header.
        def tensors(header, tail=bytes(64)):
            encoded = json.dumps(header, separators=(", ", ": ")).encode()
            return len(encoded).to_bytes(8, "little") + encoded + tail

        long_metadata = {"__metadata__": {"notes": "x" * 9000}, "w": {"dtype": "F16", "shape": [2],
                                                                       "data_offsets": [0, 4]}}
        for path, body in (("sidecar/model.gguf", b"x"), ("sidecar/data.bin", b"GGUF\x03"),
                           ("sidecar/w.bin", (40).to_bytes(8, "little") + b'{"a":{"dtype":"F32"}}' + bytes(40)),
                           ("sidecar/shard.bin", tensors(long_metadata)),
                           ("sidecar/spaced.bin", tensors({"w": {"dtype": "BF16", "shape": [1],
                                                                 "data_offsets": [0, 2]}}))):
            with self.subTest(path=path):
                with self.assertRaisesRegex(agenthub.CheckFailed, "weights"):
                    agenthub.check_weights({"bodies": {path: (body, "file")}})
        for body in (tensors({"__metadata__": {"dtype": "only metadata"}}),
                     (10 ** 6).to_bytes(8, "little") + b'{"a":{"dtype":"F32"}}',
                     (9).to_bytes(8, "little") + b'{"a":"b"} ' + bytes(4), b"\x10" + bytes(7) + b"not json at all!"):
            self.assertFalse(agenthub.safetensors(body))
        self.assertIn("1 files", agenthub.check_weights({"bodies": {"x.bin": (tensors({"a": 1}), "file")}}))

    def test_only_declared_package_tools_may_name_node(self):
        payload = agenthub.embedded(self.release.artifact("darwin-arm64", self.scratch).read_bytes())
        modules = self.staged()
        bodies = payload["bodies"]
        launcher = b"#!/usr/bin/env node\nrequire('./spawn')\n"
        bodies["sidecar/node_modules/@hyperswarm/secret-stream/package.json"] = (
            json.dumps({"name": "@hyperswarm/secret-stream", "bin": {"ss": "./bin/ss"},
                        "scripts": {"prepublish": "./tools/gen.js --all"}}).encode(), "file")
        bodies["sidecar/node_modules/@hyperswarm/secret-stream/bin/ss"] = (launcher, "file")
        bodies["sidecar/node_modules/@hyperswarm/secret-stream/tools/gen.js"] = (launcher, "file")
        self.assertIn("2 unused npm package tools", agenthub.check_runtime(payload, "darwin-arm64", modules))
        for path in ("sidecar/node_modules/@hyperswarm/secret-stream/other.js", "sidecar/src/cli.js",
                     "sidecar/node_modules/sodium-native/bin/ss"):
            with self.subTest(path=path):
                bodies[path] = (launcher, "file")
                with self.assertRaisesRegex(agenthub.CheckFailed, "system JS runtime"):
                    agenthub.check_runtime(payload, "darwin-arm64", modules)
                del bodies[path]

    def test_every_shipped_package_has_a_licensed_inventory_row(self):
        # Nested packages and the Bare runtime need rows too; a row must match its package.
        payload = agenthub.embedded(self.release.artifact("darwin-arm64", self.scratch).read_bytes())
        modules = self.staged()
        bodies = payload["bodies"]
        self.assertIn("3 shipped packages", agenthub.check_third_party(payload, "darwin-arm64", modules))
        original = bodies["licenses/THIRD_PARTY.json"]
        third = json.loads(original[0])

        def with_rows(rows):
            bodies["licenses/THIRD_PARTY.json"] = (json.dumps({"packages": rows}).encode(), "file")

        nested = "sidecar/node_modules/sodium-native/node_modules/b4a"
        bodies[f"{nested}/package.json"] = (b'{"name":"b4a","version":"1.6.0","license":"MIT"}', "file")
        with self.assertRaisesRegex(agenthub.CheckFailed, f"without an inventory row: {nested}"):
            agenthub.check_third_party(payload, "darwin-arm64", modules)
        with_rows(third["packages"] + [{"name": "b4a", "version": "1.6.0", "license": "MIT", "path": nested}])
        self.assertIn("4 shipped packages", agenthub.check_third_party(payload, "darwin-arm64", modules))
        bodies[f"{nested}/package.json"] = (b'{"name":"b4a","version":"1.6.0"}', "file")
        with self.assertRaisesRegex(agenthub.CheckFailed, "inventory row for .*b4a says"):
            agenthub.check_third_party(payload, "darwin-arm64", modules)
        del bodies[f"{nested}/package.json"]
        with_rows(third["packages"])
        bodies[f"{nested}/index.js"] = (b"", "file")
        with self.assertRaisesRegex(agenthub.CheckFailed, "without an inventory row"):
            agenthub.check_third_party(payload, "darwin-arm64", modules)
        del bodies[f"{nested}/index.js"]
        with_rows([row for row in third["packages"] if "bare-runtime" not in row["path"]])
        with self.assertRaisesRegex(agenthub.CheckFailed, "without an inventory row: .*bare-runtime-darwin-arm64"):
            agenthub.check_third_party(payload, "darwin-arm64", modules)
        unlicensed = [dict(row, license=None) if "sodium" in row["path"] else row for row in third["packages"]]
        with_rows(unlicensed)
        bodies["sidecar/node_modules/sodium-native/package.json"] = (
            b'{"name":"sodium-native","version":"5.0.1"}', "file")
        with self.assertRaisesRegex(agenthub.CheckFailed, "without a declared license: sodium-native@5.0.1"):
            agenthub.check_third_party(payload, "darwin-arm64", modules)

    def test_only_the_named_own_package_may_ship_without_a_license(self):
        # Trac's own @tracsystems/blake3 0.0.15 is accepted by exact version; nothing else is.
        payload = agenthub.embedded(self.release.artifact("darwin-arm64", self.scratch).read_bytes())
        modules = self.staged()
        bodies = payload["bodies"]
        third = json.loads(bodies["licenses/THIRD_PARTY.json"][0])
        path = "sidecar/node_modules/sodium-native"

        def ship(name, version):
            bodies[f"{path}/package.json"] = (json.dumps({"name": name, "version": version}).encode(), "file")
            rows = [dict(row, name=name, version=version, license=None) if row["path"] == path else row
                    for row in third["packages"]]
            bodies["licenses/THIRD_PARTY.json"] = (json.dumps({"packages": rows}).encode(), "file")

        ship("@tracsystems/blake3", "0.0.15")
        self.assertIn("with an exception for @tracsystems/blake3@0.0.15",
                      agenthub.check_third_party(payload, "darwin-arm64", modules))
        for name, version in (("@tracsystems/blake3", "0.0.17"), ("@tracsystems/other", "0.0.15")):
            with self.subTest(name=name, version=version):
                ship(name, version)
                with self.assertRaisesRegex(agenthub.CheckFailed, f"without a declared license: {name}@{version}"):
                    agenthub.check_third_party(payload, "darwin-arm64", modules)

    def test_provenance_binds_the_digest_receipt_and_repository(self):
        artifact = self.release.artifact("linux-x64", self.scratch)
        blob = artifact.read_bytes()
        document = agenthub.statement("linux-x64", artifact.name, blob, root=self.root)
        self.assertEqual(document["subject"], [{"name": "nacre-linux-x64",
                                                "digest": {"sha256": agenthub.sha256_file(artifact)}}])
        definition = document["predicate"]["buildDefinition"]
        self.assertEqual(definition["externalParameters"]["repository"], "https://github.com/Trac-Systems/nacre")
        self.assertEqual(definition["externalParameters"]["ref"], "refs/tags/v0.0.1")
        self.assertEqual(definition["externalParameters"]["command"], ["ci/agenthub.sh", "linux-x64"])
        self.assertEqual(definition["buildType"], "https://github.com/Trac-Systems/nacre/blob/v0.0.1/ci/agenthub.sh")
        self.assertEqual(definition["resolvedDependencies"][0]["digest"], {"gitCommit": self.release.revision})
        agenthub.check_statement("linux-x64", artifact, document, self.root)
        changed = json.loads(json.dumps(document))
        changed["predicate"]["buildDefinition"]["externalParameters"]["repository"] = "https://github.com/x/y"
        with self.assertRaisesRegex(agenthub.CheckFailed, "differs"):
            agenthub.check_statement("linux-x64", artifact, changed, self.root)
        # A statement of the wrong JSON type is a failed check, not a crash.
        for wrong in ([document], "text", 7):
            with self.assertRaisesRegex(agenthub.CheckFailed, "not a JSON object"):
                agenthub.check_statement("linux-x64", artifact, wrong, self.root)
        artifact.write_bytes(blob + b"\0")
        with self.assertRaisesRegex(agenthub.CheckFailed, "another file or digest"):
            agenthub.check_statement("linux-x64", artifact, document, self.root)

    def test_statements_name_the_real_build_and_refuse_another_target(self):
        # Windows subjects name build.ps1, and a renamed or relabelled executable gets no statement.
        artifact = self.release.artifact("win32-arm64", self.scratch)
        document = agenthub.statement("win32-arm64", artifact.name, artifact.read_bytes(), root=self.root)
        definition = document["predicate"]["buildDefinition"]
        self.assertEqual(definition["externalParameters"]["command"],
                         ["pwsh", "-File", "packaging/windows/build.ps1", "-Target", "aarch64-pc-windows-msvc"])
        self.assertTrue(definition["buildType"].endswith("/blob/v0.0.1/packaging/windows/build.ps1"))
        self.assertTrue(document["predicate"]["runDetails"]["builder"]["id"].endswith(
            f"/blob/{self.release.revision}/packaging/windows/build.ps1"))
        x64 = self.scratch / "x64"
        x64.mkdir()
        copied = self.release.artifact("win32-x64", x64)
        with self.assertRaisesRegex(agenthub.CheckFailed, "not a win32-arm64 executable"):
            agenthub.statement("win32-arm64", "nacre-win32-arm64.exe", copied.read_bytes(), root=self.root)
        relabelled = HEADERS["win32-arm64"] + copied.read_bytes()[len(HEADERS["win32-x64"]):]
        with self.assertRaisesRegex(agenthub.CheckFailed, "the payload is for win32-x64"):
            agenthub.statement("win32-arm64", "nacre-win32-arm64.exe", relabelled, root=self.root)
        with self.assertRaisesRegex(agenthub.CheckFailed, "not the win32-arm64 asset name"):
            agenthub.statement("win32-arm64", "nacre-win32-x64.exe", artifact.read_bytes(), root=self.root)
        self.assertEqual(capture(agenthub.write_provenance, "win32-arm64", copied, self.scratch / "s.json")[0], 1)

    def test_reproducibility_compares_final_digests(self):
        first, second = self.scratch / "a", self.scratch / "b"
        first.mkdir()
        second.mkdir()
        self.release.artifact("darwin-arm64", first)
        self.release.artifact("darwin-arm64", second)
        self.assertEqual(capture(agenthub.compare, "darwin-arm64", first, second)[0], 0)
        self.release.artifact("darwin-arm64", second, tail=b"timestamp")
        self.assertEqual(capture(agenthub.compare, "darwin-arm64", first, second)[0], 1)

    def test_preflight_checks_tree_tag_and_lock(self):
        self.assertEqual(agenthub.check_tree(self.root), self.release.revision)
        with self.assertRaises(agenthub.NotRun):
            agenthub.check_release_tag(False, self.root)
        with self.assertRaisesRegex(agenthub.CheckFailed, "no local tag v0.0.1"):
            agenthub.check_release_tag(True, self.root)
        git(self.root, "tag", "v0.0.1")
        self.assertEqual(agenthub.check_release_tag(True, self.root), f"v0.0.1={self.release.revision}")
        (self.root / "Cargo.lock").write_bytes(b"changed")
        with self.assertRaisesRegex(agenthub.CheckFailed, "tracked changes: Cargo.lock"):
            agenthub.check_tree(self.root)
        self.assertIn("version=0.0.1", agenthub.check_versions("linux-arm64", self.root))
        self.assertIn("3 locked packages", agenthub.stage_modules("darwin-arm64", self.scratch / "m", root=self.root))
        for platform, applies in (("darwin-arm64", True), ("linux-arm64", False)):
            self.assertEqual(agenthub._applies({"os": ["darwin"], "cpu": ["arm64"]}, platform), applies)
        self.assertFalse(agenthub._applies({"os": ["!linux"]}, "linux-x64"))
        self.assertFalse(agenthub._applies({"libc": ["musl"]}, "linux-x64"))
        self.assertTrue(agenthub._applies({"libc": ["musl"]}, "darwin-arm64"))

    def test_a_crashed_check_is_a_failed_check(self):
        # Any exception records a failure line instead of ending the command.
        checks = agenthub.Checks()
        _, out = capture(lambda: [checks.run("crash", lambda: [].missing), checks.run("ok", lambda: "fine")])
        self.assertEqual(statuses(out), {"crash": "fail", "ok": "pass"})
        self.assertIn("AttributeError", out)
        self.assertEqual(checks.exit_code(), 1)

    def test_summary_needs_every_check_of_its_run(self):
        # A missing status fails the run; the record names the checked artifact.
        results = self.scratch / "results.txt"
        artifact = self.release.artifact("linux-arm64", self.scratch)
        digest = agenthub.sha256_file(artifact)
        results.write_text(PASS_ALL, encoding="utf-8")
        code, out = capture(agenthub.summary, results, "linux-arm64", "build", False, artifact, digest)
        self.assertEqual(code, 0, out)
        record = json.loads((self.scratch / "nacre-linux-arm64.results-build.json").read_text(encoding="utf-8"))
        self.assertEqual((record["sha256"], record["artifact"], record["missing"]), (digest, artifact.name, []))
        results.write_text(PASS_ALL.replace("status=pass check=fresh-install\n", ""), encoding="utf-8")
        code, out = capture(agenthub.summary, results, "linux-arm64", "build", False, artifact, digest)
        self.assertEqual((code, json.loads(out)["missing"]), (1, ["fresh-install"]))
        results.write_text("status=pass check=tree\n", encoding="utf-8")
        self.assertEqual(capture(agenthub.summary, results, "linux-arm64", "build", False, None, None)[0], 1)
        results.write_text(PASS_ALL, encoding="utf-8")
        self.assertEqual(capture(agenthub.summary, results, "linux-arm64", "build", True, artifact, digest)[0], 3)
        artifact.write_bytes(artifact.read_bytes() + b"\0")
        code, out = capture(agenthub.summary, results, "linux-arm64", "build", False, artifact, digest)
        self.assertEqual((code, json.loads(out)["checks"]["artifact-unchanged"]), (1, "fail"))
        windows = PASS_ALL.replace("status=pass check=build-a\n", "").replace("status=pass check=build-b\n", "")
        windows = "".join(line + "\n" for line in windows.splitlines()
                          if line.split("check=")[1] not in (*RUNTIME, "reproducible"))
        results.write_text(windows, encoding="utf-8")
        self.assertEqual(capture(agenthub.summary, results, "win32-x64", "check", False, None, None)[0], 0)

    def test_sandbox_probe_needs_both_families_refused(self):
        # An IPv6 route out fails the probe although IPv4 is unreachable.
        class Fake:
            def __init__(self, family, kind):
                self.family = family

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def settimeout(self, _):
                pass

            def bind(self, _):
                pass

            def sendto(self, _, address):
                if self.family == socket.AF_INET:
                    raise OSError(errno.ENETUNREACH, "Network is unreachable")

            def connect(self, _):
                if self.family == socket.AF_INET:
                    raise OSError(errno.ENETUNREACH, "Network is unreachable")

        with patch.object(agenthub.socket, "socket", Fake):
            code, out = capture(agenthub.sandbox_probe)
        self.assertEqual(code, 1)
        self.assertIn("non-loopback AF_INET6 datagram left", out)
        refused = type("Refused", (Fake,), {"sendto": lambda self, *_: (_ for _ in ()).throw(
            OSError(errno.EPERM, "Operation not permitted")), "connect": lambda self, *_: (_ for _ in ()).throw(
            OSError(errno.EPERM, "Operation not permitted"))})
        with patch.object(agenthub.socket, "socket", refused):
            self.assertEqual(capture(agenthub.sandbox_probe)[0], 0)
            with patch.object(agenthub.sys, "platform", "linux"), \
                    patch.object(agenthub, "_routes", lambda: ["IPv6 route via eth0"]):
                code, out = capture(agenthub.sandbox_probe, True)
            self.assertEqual(code, 1)
            self.assertIn("not loopback-only: IPv6 route via eth0", out)
            with patch.object(agenthub.sys, "platform", "linux"), patch.object(agenthub, "_routes", lambda: []):
                self.assertEqual(capture(agenthub.sandbox_probe, True)[0], 0)
            with patch.object(agenthub.sys, "platform", "darwin"):
                self.assertEqual(capture(agenthub.sandbox_probe, True)[0], 1)

    def test_redaction_masks_every_credential(self):
        # Tickets, cookies, CSRF tokens, handles and bootstrap secrets never reach a log.
        secret = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b"=")
        self.assertEqual(len(secret), 43)
        text = (b'url "http://127.0.0.1:9/#ticket=' + secret + b'" Set-Cookie: nacre_session=' + secret[:20]
                + b'; Path=/v1/\nbare ' + secret + b' end\nBearer abc.def X-Nacre-CSRF: shortone\n'
                + b"sha256=" + b"a" * 64 + b" runtime 0.0.1-" + b"b" * 32 + b"\n")
        out = io.BytesIO()
        agenthub.redact(io.BytesIO(text), out)
        masked = out.getvalue()
        for leaked in (secret, secret[:20], b"abc.def", b"shortone"):
            self.assertNotIn(leaked, masked)
        self.assertIn(b"sha256=" + b"a" * 64, masked)
        self.assertIn(b"0.0.1-" + b"b" * 32, masked)
        self.assertEqual(masked.count(b"[redacted]"), 5)

    # ------------------------------------------------------------ release

    def tag(self, revision="HEAD"):
        git(self.root, "tag", "-f", "v0.0.1", revision)

    def source_archive(self, extra=None, members=None):
        archive = self.scratch / "nacre-0.0.1.tar.gz"
        archive.unlink(missing_ok=True)
        git(self.root, "archive", "--format=tar.gz", "--prefix=nacre-0.0.1/", "-o", str(archive), "v0.0.1")
        if extra or members:
            unpacked = self.scratch / "unpacked"
            shutil.rmtree(unpacked, ignore_errors=True)
            with tarfile.open(archive) as source:
                source.extractall(unpacked, filter="data")
            if extra:
                (unpacked / "nacre-0.0.1" / extra).write_text("extra", encoding="utf-8")
            archive.unlink()
            with tarfile.open(archive, "w:gz", pax_headers={"comment": self.release.revision}) as changed:
                for member in members or ():
                    info = tarfile.TarInfo(member[0])
                    info.size = len(member[1])
                    changed.addfile(info, io.BytesIO(member[1]))
                changed.add(unpacked / "nacre-0.0.1", arcname="nacre-0.0.1")
        return archive

    def dists(self, results=PASS_ALL):
        dists = []
        for platform in agenthub.PLATFORMS:
            dist = self.scratch / platform
            dist.mkdir()
            artifact = self.release.artifact(platform, dist)
            document = agenthub.statement(platform, artifact.name, artifact.read_bytes(), root=self.root)
            artifact.with_name(f"{artifact.name}.intoto.json").write_text(json.dumps(document), encoding="utf-8")
            self.results(artifact, results)
            dists.append(dist)
        return dists

    def results(self, artifact, results=PASS_ALL):
        """The gate's results records: the run summary, and on Windows also verify.ps1's."""
        platform = next(p for p, t in agenthub.PLATFORMS.items() if bundle.asset_name(t) == artifact.name)
        digest = agenthub.sha256_file(artifact)
        text = self.scratch / f"{platform}-results.txt"
        text.write_text(results, encoding="utf-8")
        kind = "build" if platform in UNIX else "check"
        capture(agenthub.summary, text, platform, kind, False, artifact, digest)
        if platform not in UNIX:
            verify = {"target": agenthub.PLATFORMS[platform], "sha256": digest, "failed": 0,
                      "checks": {name: "pass" for name in WINDOWS_VERIFY}}
            artifact.with_name(f"{artifact.name}.results-windows.json").write_text(json.dumps(verify))

    def run_release(self, dists, archive, out, allow_missing=False, release_mode=False):
        return capture(agenthub.release, out, archive, dists, allow_missing, release_mode, root=self.root)

    def test_release_manifest_fills_every_digest_from_verified_assets(self):
        dists = self.dists()
        self.tag()
        archive = self.source_archive()
        out = self.scratch / "agenthub.json"
        code, log = self.run_release(dists, archive, out)
        self.assertEqual(code, 0, log)
        released = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(released["source"]["sha256"], hashlib.sha256(archive.read_bytes()).hexdigest())
        for platform, asset in released["runtime"]["assets"].items():
            target = agenthub.PLATFORMS[platform]
            self.assertEqual(asset["sha256"], agenthub.sha256_file(self.scratch / platform / bundle.asset_name(target)))
        self.assertEqual(self.run_release(dists, archive, out)[0], 1, "an existing manifest is replaced")

    def test_release_needs_passing_results_for_the_exact_digest(self):
        # Failed, missing or foreign results keep an asset out of the release.
        self.tag()
        archive = self.source_archive()
        out = self.scratch / "agenthub.json"
        dists = self.dists()
        darwin = dists[0] / "nacre-darwin-arm64"
        record = darwin.with_name("nacre-darwin-arm64.results-build.json")
        for change, expected in (
                (lambda: self.results(darwin, PASS_ALL.replace("pass check=third-party-licenses",
                                                               "fail check=third-party-licenses")),
                 "failed third-party-licenses"),
                (lambda: self.results(darwin, PASS_ALL.replace("pass check=fresh-install", "not run check=fresh-install")),
                 "no passing result for fresh-install"),
                (lambda: record.unlink(), "no passing result for tree")):
            with self.subTest(expected=expected):
                change()
                code, log = self.run_release(dists, archive, out)
                self.assertEqual(code, 1)
                self.assertFalse(out.exists())
                self.assertIn(expected, log)
                self.results(darwin)
        # Results for an earlier build of the same asset do not count for this digest.
        self.release.artifact("darwin-arm64", dists[0], tail=b"rebuilt")
        document = agenthub.statement("darwin-arm64", darwin.name, darwin.read_bytes(), root=self.root)
        darwin.with_name(f"{darwin.name}.intoto.json").write_text(json.dumps(document), encoding="utf-8")
        code, log = self.run_release(dists, archive, out)
        self.assertIn("is for another digest", log)
        self.results(darwin)
        windows = dists[-1] / "nacre-win32-x64.exe"
        windows.with_name("nacre-win32-x64.exe.results-windows.json").unlink()
        code, log = self.run_release(dists, archive, out)
        self.assertIn("no passing result for windows/clean-machine", log)
        self.results(windows)
        # An oversized replacement with a regenerated statement and results is refused at assembly.
        with patch.object(bundle, "SIZE_LIMIT", 64):
            code, log = self.run_release(dists, archive, out)
        self.assertEqual(code, 1)
        self.assertIn("not below the 200 MiB limit", log)
        # A copied x64 executable under the ARM64 name, with a fresh statement and results.
        arm = dists[-2] / "nacre-win32-arm64.exe"
        shutil.copyfile(windows, arm)
        self.results(arm)
        code, log = self.run_release(dists, archive, out)
        self.assertIn("is not a win32-arm64 executable", log)
        self.assertFalse(out.exists())

    def test_release_takes_the_lifecycle_checks_verify_records(self):
        # verify.ps1 records start-status, dashboard-ticket and stop with -Data, and only
        # `lifecycle` as not run without it. The gate requires the three recorded checks.
        self.assertEqual([name for name in agenthub.required_results("win32-x64", False) if name.startswith("windows/")],
                         [f"windows/{name}" for name in WINDOWS_VERIFY])
        self.assertNotIn("windows/lifecycle", agenthub.required_results("win32-arm64", True))
        self.tag()
        archive = self.source_archive()
        out = self.scratch / "agenthub.json"
        dists = self.dists()
        windows = dists[-1] / "nacre-win32-x64.exe"
        record = windows.with_name("nacre-win32-x64.exe.results-windows.json")
        common = {name: "pass" for name in WINDOWS_VERIFY[:8]}
        for checks, expected in (
                ({**common, "lifecycle": "not run"}, "no passing result for windows/start-status"),
                ({**common, "start-status": "fail", "dashboard-ticket": "not run", "stop": "not run"},
                 "failed windows/start-status"),
                ({**common, "start-status": "pass", "dashboard-ticket": "pass", "stop": "not run"},
                 "no passing result for windows/stop")):
            with self.subTest(expected=expected):
                record.write_text(json.dumps({"target": agenthub.PLATFORMS["win32-x64"],
                                              "sha256": agenthub.sha256_file(windows), "failed": 0,
                                              "checks": checks}))
                code, log = self.run_release(dists, archive, out)
                self.assertEqual(code, 1)
                self.assertIn(expected, log)
                self.assertFalse(out.exists())
        self.results(windows)
        code, log = self.run_release(dists, archive, out)
        self.assertEqual(code, 0, log)

    def test_release_mode_verifies_every_attestation(self):
        self.tag()
        archive = self.source_archive()
        out = self.scratch / "agenthub.json"
        release_results = PASS_ALL.replace("not run check=release-tag", "pass check=release-tag").replace(
            "not run check=attestation", "pass check=attestation")
        dists = self.dists(release_results)
        verified = []
        with patch.object(agenthub, "gh_attestation", lambda path, manifest, commit, signed: verified.append(
                (path.name, commit))):
            code, log = self.run_release(dists, archive, out, release_mode=True)
        self.assertEqual(code, 0, log)
        self.assertEqual(sorted(verified), sorted((bundle.asset_name(t), self.release.revision)
                                                  for t in bundle.TARGETS))
        out.unlink()
        with patch.object(agenthub, "gh_attestation", lambda *_: (_ for _ in ()).throw(
                agenthub.CheckFailed("gh attestation verify: no attestation"))):
            self.assertEqual(self.run_release(dists, archive, out, release_mode=True)[0], 1)
        for dist in dists:
            for artifact in dist.glob("nacre-*"):
                if artifact.suffix in ("", ".exe"):
                    self.results(artifact)
        with patch.object(agenthub, "gh_attestation", lambda *_: "signed"):
            code, log = self.run_release(dists, archive, out, release_mode=True)
        self.assertIn("no passing result for release-tag", log)
        code, log = self.run_release(dists[:1], archive, out, allow_missing=True, release_mode=True)
        self.assertIn("--allow-missing is for dry runs only", log)
        self.assertFalse(out.exists())

    def test_release_takes_the_manifest_and_revision_from_the_tag(self):
        # Assets, archive and manifest must name the tagged commit; the working copy's
        # agenthub.json never enters the release.
        dists = self.dists()
        out = self.scratch / "agenthub.json"
        self.assertIn("no local tag v0.0.1", self.run_release(dists, self.scratch / "none.tgz", out)[1])
        self.tag()
        archive = self.source_archive()
        manifest = json.loads((self.root / "agenthub.json").read_text(encoding="utf-8"))
        manifest["run"]["start"]["argv"].append("--changed")
        (self.root / "agenthub.json").write_text(json.dumps(manifest), encoding="utf-8")
        code, log = self.run_release(dists, archive, out)
        self.assertEqual(code, 0, log)
        self.assertNotIn("--changed", out.read_text(encoding="utf-8"))
        out.unlink()
        git(self.root, "commit", "-q", "-am", "moved")
        self.tag()
        code, log = self.run_release(dists, self.source_archive(), out)
        self.assertEqual(code, 1)
        self.assertIn(f"was built from {self.release.revision}", log)
        self.assertFalse(out.exists())

    def test_release_refuses_changed_archives_and_inputs(self):
        # Archive members are canonical and unique; inputs never change after checks.
        dists = self.dists()
        self.tag()
        out = self.scratch / "agenthub.json"
        for options, expected in (
                ({"extra": "planted.txt"}, "paths differ"),
                ({"members": [("nacre-0.0.1/LICENSE", b"forged")]}, "repeats nacre-0.0.1/LICENSE"),
                ({"members": [("nacre-0.0.1", b"file")]}, "non-folder entry"),
                ({"members": [("nacre-0.0.1/./x", b"x")]}, "noncanonical"),
                ({"members": [("nacre-0.0.1//x", b"x")]}, "noncanonical"),
                ({"members": [("other/x", b"x")]}, "second top folder")):
            with self.subTest(expected=expected):
                code, log = self.run_release(dists, self.source_archive(**options), out)
                self.assertEqual(code, 1)
                self.assertIn(expected, log)
                self.assertFalse(out.exists())
        archive = self.source_archive()
        self.assertEqual(self.run_release(dists[:-1], archive, out)[0], 1)
        self.assertFalse(out.exists())
        self.assertEqual(self.run_release(dists[:-1], archive, out, True)[0], 0)
        out.unlink()
        statement = dists[0] / "nacre-darwin-arm64.intoto.json"
        good = statement.read_text(encoding="utf-8")
        document = json.loads(good)
        document["subject"][0]["digest"]["sha256"] = "0" * 64
        statement.write_text(json.dumps(document), encoding="utf-8")
        self.assertEqual(self.run_release(dists, archive, out)[0], 1)
        self.assertFalse(out.exists())
        statement.write_text(good, encoding="utf-8")
        # A rebuild replaces one asset while the source archive is checked.
        darwin = dists[0] / "nacre-darwin-arm64"
        original = agenthub.check_source_archive

        def replace_during_check(data, revision, root):
            darwin.write_bytes(darwin.read_bytes() + b"\0")
            return original(data, revision, root)

        with patch.object(agenthub, "check_source_archive", replace_during_check):
            code, log = self.run_release(dists, archive, out)
        self.assertEqual(code, 1)
        self.assertIn("changed after verification: nacre-darwin-arm64", log)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
