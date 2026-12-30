"""AgentHub packaging: payload encoding, selection, refusals and the release manifest."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("packaging_bundle", ROOT / "packaging/bundle.py")
bundle = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = bundle
_spec.loader.exec_module(bundle)

PLATFORMS = ["darwin-arm64", "linux-arm64", "linux-x64", "win32-arm64", "win32-x64"]


def write(path, data=b"x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


class Checkout:
    """A minimal checkout with a prepared sidecar for every platform's Bare runtime."""

    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()
        self.root = Path(self.dir.name)
        root = self.root
        write(root / "Cargo.toml", b'[workspace.package]\nversion = "1.2.3"\n')
        for name in ("Cargo.lock", "LICENSE", "rust-toolchain.toml", "SKILL.md"):
            write(root / name, name.encode())
        for name in ("LICENSE", "NACRE.md", "SHA256SUMS"):
            write(root / "third_party/randomx" / name, name.encode())
        sidecar = root / "sidecar"
        write(sidecar / "main.js", b"import addon from 'sodium-native';\nimport './src/runtime.js'\n")
        write(sidecar / "package.json", b'{"type":"module"}')
        write(sidecar / "package-lock.json", b"{}")
        write(sidecar / "src/runtime.js")
        write(sidecar / "vendor/intercom-sidechannel/index.js")
        modules = sidecar / "node_modules"
        for platform in PLATFORMS:
            suffix = ".exe" if platform.startswith("win32") else ""
            write(modules / f"bare-runtime-{platform}/bin/bare{suffix}", platform.encode())
            write(modules / f"bare-runtime-{platform}/package.json",
                  json.dumps({"name": f"bare-runtime-{platform}", "version": "1.0.0",
                              "license": "Apache-2.0"}).encode())
            write(modules / f"sodium-native/prebuilds/{platform}/sodium-native.bare", platform.encode())
        write(modules / "sodium-native/prebuilds/linux-x64-musl/sodium-native.bare")
        write(modules / "sodium-native/package.json",
              b'{"name":"sodium-native","version":"5.0.1","license":"MIT"}')
        write(modules / "sodium-native/index.js")
        write(modules / "@hyperswarm/secret-stream/package.json",
              b'{"name":"@hyperswarm/secret-stream","version":"6.0.0","license":"Apache-2.0"}')
        write(modules / ".package-lock.json")
        write(modules / ".bin/placeholder")
        write(modules / "sodium-native/.github/workflow.yml")

    def collect(self, target):
        return bundle.collect(target, self.root, revision="1" * 40, rustc="rustc 1.99.1\n")

    def close(self):
        self.dir.cleanup()


class PayloadTest(unittest.TestCase):
    def setUp(self):
        self.checkout = Checkout()
        self.addCleanup(self.checkout.close)

    def test_selects_only_the_target_runtime_and_addons(self):
        for target, (platform, suffix) in bundle.TARGETS.items():
            with self.subTest(target=target):
                files = {path: (body, kind) for path, body, kind in self.checkout.collect(target)}
                self.assertEqual(files[f"sidecar/bare{suffix}"], (platform.encode(), "image"))
                prebuilds = [path for path in files if "/prebuilds/" in path]
                self.assertEqual(prebuilds, [f"sidecar/node_modules/sodium-native/prebuilds/{platform}/sodium-native.bare"])
                self.assertEqual(files[prebuilds[0]][1], "image")
                self.assertFalse(any("bare-runtime-" in path for path in files), "a second Bare copy")
                self.assertFalse(any("/." in path for path in files), "a dot entry")
                self.assertEqual(files["SKILL.md"][0], b"SKILL.md")
                for name in ("licenses/LICENSE", "licenses/randomx/LICENSE", "licenses/randomx/NACRE.md",
                             "licenses/randomx/SHA256SUMS", "licenses/THIRD_PARTY.json", "BUILD.json"):
                    self.assertIn(name, files)
                third = json.loads(files["licenses/THIRD_PARTY.json"][0])
                self.assertEqual([p["name"] for p in third["packages"]],
                                 ["@hyperswarm/secret-stream", f"bare-runtime-{platform}", "sodium-native"])
                receipt = json.loads(files["BUILD.json"][0])
                self.assertEqual((receipt["target"], receipt["platform"], receipt["version"]), (target, platform, "1.2.3"))
                self.assertEqual(receipt["revision"], "1" * 40)
                self.assertIs(receipt["dirty"], False)
                self.assertEqual(receipt["randomx_sha256sums_sha256"], hashlib.sha256(b"SHA256SUMS").hexdigest())

    def test_inventory_names_nested_packages_and_the_bare_runtime(self):
        modules = self.checkout.root / "sidecar/node_modules"
        nested = modules / "sodium-native/node_modules/b4a"
        write(nested / "package.json", b'{"name":"b4a","version":"1.6.0"}')
        write(nested / "index.js")
        write(modules / "sodium-native/node_modules/@scope/inner/lib/index.js")
        files = {path: body for path, body, _ in self.checkout.collect("aarch64-apple-darwin")}
        third = json.loads(files["licenses/THIRD_PARTY.json"])
        self.assertEqual([(p["path"], p["name"], p["license"]) for p in third["packages"]], [
            ("sidecar/node_modules/@hyperswarm/secret-stream", "@hyperswarm/secret-stream", "Apache-2.0"),
            ("sidecar/node_modules/bare-runtime-darwin-arm64", "bare-runtime-darwin-arm64", "Apache-2.0"),
            ("sidecar/node_modules/sodium-native", "sodium-native", "MIT"),
            ("sidecar/node_modules/sodium-native/node_modules/@scope/inner", None, None),
            ("sidecar/node_modules/sodium-native/node_modules/b4a", "b4a", None),
        ])
        self.assertEqual(bundle.declared_license({"licenses": [{"type": "MIT"}, {"type": "BSD"}]}), "MIT OR BSD")

    def test_revision_inputs_and_another_dependency_tree(self):
        root = self.checkout.root
        git = ["git", "-c", "user.name=nacre-test", "-c", "user.email=nacre-test@example.invalid"]
        (root / ".gitignore").write_text("sidecar/node_modules/\n", encoding="utf-8")
        for argv in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "fixture"]):
            bundle.subprocess.run(git + argv, cwd=root, check=True, capture_output=True)
        write(root / "sidecar/src/untracked.js", b"planted")
        write(root / "sidecar/src/runtime.js", b"changed")
        write(root / "SKILL.md", b"changed")
        target = "aarch64-apple-darwin"
        working = {path: body for path, body, _ in self.checkout.collect(target)}
        self.assertIn("sidecar/src/untracked.js", working)
        tracked = {path: body for path, body, _ in bundle.collect(
            target, root, source="HEAD", revision="1" * 40, rustc="r")}
        self.assertNotIn("sidecar/src/untracked.js", tracked)
        self.assertEqual(tracked["sidecar/src/runtime.js"], b"x")
        self.assertEqual(tracked["SKILL.md"], b"SKILL.md")
        other = Path(self.checkout.dir.name) / "staged" / "node_modules"
        shutil.copytree(root / "sidecar/node_modules", other)
        write(other / "sodium-native/index.js", b"staged")
        staged = {path: body for path, body, _ in bundle.collect(
            target, root, node_modules=other, source="HEAD", revision="1" * 40, rustc="r")}
        self.assertEqual(staged["sidecar/node_modules/sodium-native/index.js"], b"staged")
        (root / "sidecar/src/link.js").unlink(missing_ok=True)
        write(root / "sidecar/src/target.js")
        (root / "sidecar/src/link.js").symlink_to("target.js")
        for argv in (["add", "-A"], ["commit", "-q", "-m", "link"]):
            bundle.subprocess.run(git + argv, cwd=root, check=True, capture_output=True)
        with self.assertRaisesRegex(bundle.BundleError, "link or special file: sidecar/src/link.js"):
            bundle.collect(target, root, source="HEAD", revision="1" * 40, rustc="r")

    def test_payload_is_deterministic_and_round_trips(self):
        target = "aarch64-pc-windows-msvc"
        first = bundle.payload(target, self.checkout.root, revision="1" * 40, rustc="r")
        second = bundle.payload(target, self.checkout.root, revision="1" * 40, rustc="r")
        self.assertEqual(first, second)
        header = bundle.parse(first)
        self.assertEqual(header["platform"], "win32-arm64")
        self.assertEqual(header["end"], len(first))
        paths = [item["path"] for item in header["files"]]
        self.assertEqual(paths, sorted(paths, key=str.encode))
        self.assertTrue(first.startswith(bundle.MAGIC))
        (length,) = struct.unpack_from("<I", first, len(bundle.MAGIC))
        encoded = first[len(bundle.MAGIC) + 4:len(bundle.MAGIC) + 4 + length]
        self.assertEqual(json.loads(encoded)["format"], 1)

    def test_refuses_weights_links_and_missing_runtime(self):
        target = "aarch64-apple-darwin"
        modules = self.checkout.root / "sidecar/node_modules"
        write(modules / "model/weights.safetensors")
        with self.assertRaisesRegex(bundle.BundleError, "weights"):
            self.checkout.collect(target)
        (modules / "model/weights.safetensors").unlink()
        (modules / "link.js").symlink_to(modules / "sodium-native/index.js")
        with self.assertRaisesRegex(bundle.BundleError, "link"):
            self.checkout.collect(target)
        (modules / "link.js").unlink()
        shutil.rmtree(modules / "bare-runtime-darwin-arm64")
        with self.assertRaisesRegex(bundle.BundleError, "Bare runtime"):
            self.checkout.collect(target)
        shutil.rmtree(modules)
        with self.assertRaisesRegex(bundle.BundleError, "npm ci"):
            self.checkout.collect(target)

    def test_refuses_case_aliases_and_file_directory_clashes(self):
        bundle.check_paths(["a/b", "a/c", "B"])
        for paths in (["src/Runtime.js", "src/runtime.js"], ["a", "a"], ["a", "A/b"], ["a/b", "a"]):
            with self.subTest(paths=paths), self.assertRaisesRegex(bundle.BundleError, "case-insensitively"):
                bundle.check_paths(paths)

    def test_collection_and_inspection_reject_paths_the_runtime_cannot_use(self):
        target = "aarch64-pc-windows-msvc"
        files = self.checkout.collect(target)
        path = self.checkout.root / "sidecar/src/extra file.js"
        write(path)
        with self.assertRaisesRegex(bundle.BundleError, "invalid payload path"):
            self.checkout.collect(target)
        path.unlink()
        with tempfile.TemporaryDirectory() as scratch:
            artifact = Path(scratch) / "nacre.exe"
            for path in ("sidecar/src/extra file.js", "src/COM0.txt", "src/end.", "a//b",
                         "á", "a/" * 24 + "b", "a" * 129, "/".join(["a" * 100] * 4) + "/b"):
                with self.subTest(path=path):
                    artifact.write_bytes(bundle.pack("win32-arm64", "1.2.3", files + [(path, b"x", "file")]))
                    with self.assertRaises(bundle.BundleError):
                        bundle.inspect(artifact)

    def test_collection_reports_walk_errors(self):
        target = "aarch64-pc-windows-msvc"
        src = self.checkout.root / "sidecar/src"
        shutil.rmtree(src)
        with self.assertRaisesRegex(bundle.BundleError, "sidecar[/\\\\]src"):
            self.checkout.collect(target)
        walk = bundle.os.walk

        def denied(base, **options):
            if base == src:
                if "onerror" in options:
                    options["onerror"](PermissionError(13, "Permission denied", str(base)))
                return iter(())
            return walk(base, **options)

        with patch.object(bundle.os, "walk", side_effect=denied):
            with self.assertRaisesRegex(bundle.BundleError, "Permission denied"):
                self.checkout.collect(target)

    def test_inspection_requires_the_entry_scripts_imports(self):
        files = self.checkout.collect("aarch64-pc-windows-msvc")
        with tempfile.TemporaryDirectory() as scratch:
            artifact = Path(scratch) / "nacre.exe"
            for missing in ("sidecar/src/runtime.js", "sidecar/node_modules/sodium-native/package.json"):
                with self.subTest(missing=missing):
                    incomplete = [entry for entry in files if entry[0] != missing]
                    artifact.write_bytes(bundle.pack("win32-arm64", "1.2.3", incomplete))
                    with self.assertRaisesRegex(bundle.BundleError, f"the payload lacks {missing}"):
                        bundle.inspect(artifact)

    def test_build_passes_remap_flags_as_indivisible_arguments(self):
        target = "aarch64-pc-windows-msvc"
        with tempfile.TemporaryDirectory(prefix="Sam Lee ") as scratch:
            out = Path(scratch)
            cargo_home = out / ".cargo"
            artifact = out / "cargo" / target / "release" / "nacre.exe"
            payload = bundle.pack("win32-arm64", "1.2.3", self.checkout.collect(target))
            write(artifact, payload)
            with patch.dict(bundle.os.environ, {"CARGO_HOME": str(cargo_home)}), \
                    patch.object(bundle, "payload", return_value=payload), \
                    patch.object(bundle, "receipt", return_value=b'{"revision":"test"}'), \
                    patch.object(bundle.subprocess, "run") as cargo:
                bundle.build(target, out)
            self.assertEqual(cargo.call_args.kwargs["env"]["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"), [
                f"--remap-path-prefix={bundle.ROOT}=/nacre", f"--remap-path-prefix={cargo_home.resolve()}=/cargo",
            ])

    def test_inspect_finds_exactly_one_payload_in_an_executable(self):
        target = "aarch64-apple-darwin"
        blob = bundle.payload(target, self.checkout.root, revision="1" * 40, rustc="r")
        with tempfile.TemporaryDirectory() as scratch:
            artifact = Path(scratch) / "nacre-darwin-arm64"
            artifact.write_bytes(b"\x7fELF-ish prefix" + bundle.MAGIC + b"\xff\xff" + blob + b"suffix")
            summary = bundle.inspect(artifact)
            self.assertEqual(summary["platform"], "darwin-arm64")
            self.assertEqual(summary["payload_bytes"], len(blob))
            artifact.write_bytes(blob + blob)
            with self.assertRaisesRegex(bundle.BundleError, "exactly one"):
                bundle.inspect(artifact)
            changed = bytearray(blob)
            changed[-1] ^= 1
            artifact.write_bytes(bytes(changed))
            with self.assertRaisesRegex(bundle.BundleError, "exactly one"):
                bundle.inspect(artifact)

    def test_size_limit_is_strictly_below_200_mib(self):
        bundle.check_size(209_715_199)
        for size in (209_715_200, 209_715_201):
            with self.assertRaises(bundle.BundleError):
                bundle.check_size(size)

    def test_gate_build_writes_metadata_at_the_standalone_size_limit(self):
        target = "aarch64-apple-darwin"
        size = 200 * 1024 * 1024
        payload = bundle.pack("darwin-arm64", "1.2.3", self.checkout.collect(target))
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch)
            built = out / "cargo" / target / "release" / "nacre"
            write(built, payload)
            with built.open("r+b") as artifact:
                artifact.truncate(size)

            argv = ["build", "--target", target, "--out-dir", str(out)]
            metadata = out / "nacre-darwin-arm64.json"
            with patch.object(bundle, "payload", return_value=payload), \
                    patch.object(bundle, "receipt", return_value=b'{"revision":"test"}'), \
                    patch.object(bundle.subprocess, "run"), \
                    redirect_stderr(io.StringIO()) as stderr, redirect_stdout(io.StringIO()):
                self.assertEqual(bundle.main(argv), 1)
                self.assertIn(f"{size} bytes is not below the 200 MiB limit", stderr.getvalue())
                self.assertFalse(metadata.exists())
                self.assertEqual(bundle.main([*argv, "--defer-size-check"]), 0, stderr.getvalue())

            record = json.loads(metadata.read_text(encoding="utf-8"))
            self.assertEqual(record["size"], size)
            self.assertEqual((out / record["file"]).stat().st_size, size)
            with self.assertRaises(bundle.BundleError):
                bundle.check_size(record["size"])


class ManifestTest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((ROOT / "agenthub.json").read_text(encoding="utf-8"))

    def test_every_target_has_one_executable_and_no_committed_digest(self):
        assets = self.manifest["runtime"]["assets"]
        self.assertEqual(list(assets), PLATFORMS)
        names = {bundle.asset_name(target): bundle.TARGETS[target][0] for target in bundle.TARGETS}
        for platform, asset in assets.items():
            self.assertEqual(asset, {"file": next(n for n, p in names.items() if p == platform)})
        self.assertEqual(self.manifest["source"]["sha256"], bundle.PLACEHOLDER)
        self.assertEqual(self.manifest["version"], bundle.workspace_version())

    def test_release_manifest_only_adds_digests(self):
        digests = {bundle.asset_name(target): hashlib.sha256(target.encode()).hexdigest() for target in bundle.TARGETS}
        released = bundle.release_manifest(self.manifest, digests, "c" * 64)
        self.assertEqual(released["source"]["sha256"], "c" * 64)
        for platform, asset in released["runtime"]["assets"].items():
            self.assertRegex(asset["sha256"], r"^[0-9a-f]{64}$")
        # AgentHub's archive check: the tagged manifest plus the release digests equals the detached manifest.
        restored = json.loads(json.dumps(released))
        for asset in restored["runtime"]["assets"].values():
            del asset["sha256"]
        restored["source"]["sha256"] = self.manifest["source"]["sha256"]
        self.assertEqual(restored, self.manifest)
        self.assertEqual(self.manifest["runtime"]["assets"]["win32-x64"], {"file": "nacre-win32-x64.exe"})

    def test_release_manifest_refuses_a_missing_target(self):
        digests = {bundle.asset_name(target): "a" * 64 for target in bundle.TARGETS if not target.startswith("x86_64-pc")}
        with self.assertRaisesRegex(bundle.BundleError, "win32-x64"):
            bundle.release_manifest(self.manifest, digests)


    def test_replaced_network_record_is_tracked_and_names_the_release_tag(self):
        record = bundle.check_replaced_networks(self.manifest)
        self.assertNotIn(record["genesis"], record["replaced"])
        listed = dict(record, replaced=["5" * 64])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "replaced-networks.json"
            path.write_text(json.dumps(dict(listed, tag=self.manifest["source"]["tag"])), encoding="utf-8")
            bundle.check_replaced_networks(self.manifest, path)
            path.write_text(json.dumps(dict(listed, tag="v9.9.9")), encoding="utf-8")
            with self.assertRaisesRegex(bundle.BundleError, "v9.9.9"):
                bundle.check_replaced_networks(self.manifest, path)
            path.write_text(json.dumps(dict(record, url="https://example.invalid/")), encoding="utf-8")
            with self.assertRaisesRegex(bundle.BundleError, "fields"):
                bundle.check_replaced_networks(self.manifest, path)
            with self.assertRaisesRegex(bundle.BundleError, "unreadable"):
                bundle.check_replaced_networks(self.manifest, Path(temp) / "absent.json")


if __name__ == "__main__":
    unittest.main()
