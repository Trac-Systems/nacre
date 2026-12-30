"""Checks for the AgentHub release gate in `ci/agenthub.sh` (spec 13 §6).

Standard library only. Every check prints one `status=<pass|fail|not run> check=<name>` line, as
packaging/windows/verify.ps1 does. A command exits 1 if any of its checks failed, else 0. A
check that raises any error fails; it never ends the command without its status line.

    preflight --platform P [--release] [--modules DIR]
                                                clean tree, versions and tag, the locked sidecar
                                                packages staged from integrity-checked tarballs
                                                (into DIR/node_modules), RandomX pin
    stage-modules --platform P --out DIR        only the staged sidecar packages
    compare --platform P A B                    two clean builds of P have one SHA-256
    verify-artifact --platform P --artifact F   size, image, payload, build receipt and contents
    provenance --platform P --artifact F --out S
                                                the in-toto SLSA provenance statement for F
    verify-provenance --platform P --artifact F --statement S [--release] [--bundle B]
                                                S names F, the checkout and the repository; with
                                                --release also the signed GitHub attestation
    summary --results R --platform P --kind K --release 0|1 [--artifact F --digest D]
                                                the JSON summary of one gate run; with an artifact
                                                also its results record beside it
    release --out FILE --source-archive TAR [--release] [--tag T] [--allow-missing] -- DIST...
                                                the detached agenthub.json for every declared asset
    sandbox-probe [--confined]                  non-loopback sends are refused here
    redact                                      copy stdin to stdout with credentials masked
    digest FILE                                 the SHA-256 of FILE

Nothing here signs, publishes or uploads. Only `verify-provenance --release` and
`release --release` contact GitHub, through `gh attestation verify`, and only the release
step runs them.
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("agenthub_bundle", ROOT / "packaging" / "bundle.py")
bundle = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = bundle
_spec.loader.exec_module(bundle)

PLATFORMS = {platform: target for target, (platform, _) in bundle.TARGETS.items()}
UNIX = ("darwin-arm64", "linux-arm64", "linux-x64")
RANDOMX_RELEASE = "v2.0.1"
RANDOMX_COMMIT = "aaafe71322df6602c21a5c72937ac284724ae561"
RANDOMX_SALT = "NacreRX1"
RANDOMX_ITERATIONS = "2304"
STATEMENT = "https://in-toto.io/Statement/v1"
SLSA = "https://slsa.dev/provenance/v1"
# The executable formats of each declared platform: (magic, machine) checked by _image.
MACHO_ARM64 = 0x0100000C
ELF_MACHINES = {"linux-arm64": 183, "linux-x64": 62}
PE_MACHINES = {"win32-arm64": 0xAA64, "win32-x64": 0x8664}
# A model file the payload must never carry, by name or by leading bytes.
WEIGHT_MAGIC = (b"GGUF", b"GGML", b"ggjt", b"ggml")
# The safetensors format caps its JSON header at 100 MB.
SAFETENSORS_HEADER = 100_000_000
JS_SHEBANG = re.compile(rb"^#![^\n]*\b(node|nodejs|deno|bun)\b")
# Errors a confined process gets at once for a non-loopback send. A family with no
# route or no address cannot send either. A real network accepts a datagram to the
# documentation ranges and leaves a connection pending.
REFUSED = {errno.EPERM, errno.EACCES, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL,
           errno.EAFNOSUPPORT}
PROBES = ((socket.AF_INET, ("192.0.2.1", 9)),  # RFC 5737 TEST-NET-1
          (socket.AF_INET6, ("2001:db8::1", 9)))  # RFC 3849 documentation prefix
# Every Nacre credential (bootstrap, handle, ticket, CSRF token, session, local key) is 32
# random bytes in unpadded base64url: exactly 43 characters.
SECRET = re.compile(rb"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])")
LABELLED = re.compile(rb"(#ticket=|nacre_session=|Bearer |X-Nacre-CSRF: )[^\s;\"',&]+", re.IGNORECASE)

# The checks of one gate run, by group. Every run reports all of them.
PREFLIGHT = ("tree", "versions", "release-tag", "sidecar-lock", "randomx-pin")
BUILDS = ("build-a", "build-b", "reproducible")
ARTIFACT = ("name", "size", "image", "payload", "locked-modules", "receipt", "contents", "runtime", "weights",
            "licenses", "third-party-licenses")
PROVENANCE = ("provenance", "attestation")
RUNTIME = ("sandbox", "work-modes", "manifest-2", "fresh-install")
RELEASE_ONLY = ("release-tag", "attestation")
# The checks packaging/windows/verify.ps1 records with -Data. Without -Data it records only
# `lifecycle` as not run, so the three lifecycle checks stay missing.
WINDOWS_VERIFY = ("clean-machine", "size", "image", "manifest", "payload", "version", "inventory", "mcp",
                  "start-status", "dashboard-ticket", "stop")
# Checks that judge release terms, not what the executable is. A failure fails the gate but
# does not stop the gate from running the executable.
TERMS = ("size", "licenses", "third-party-licenses")
# Bundled packages that may ship without a declared license, by exact name and version. Each is
# Trac's own code, shipped unchanged. Any other version still fails.
OWN_UNLICENSED = frozenset({("@tracsystems/blake3", "0.0.15")})


class Checks:
    def __init__(self):
        self.failed = 0

    def record(self, name: str, status: str, detail: str = "") -> None:
        line = f"status={status} check={name}"
        if detail:
            line += f" detail={detail}"
        print(line, flush=True)
        if status == "fail":
            self.failed += 1

    def run(self, name: str, check) -> None:
        """Run check(); None or a detail string passes, NotRun skips, and any error fails."""
        try:
            detail = check()
        except NotRun as skipped:
            self.record(name, "not run", str(skipped))
        except (CheckFailed, bundle.BundleError, OSError, ValueError, KeyError,
                subprocess.CalledProcessError) as error:
            self.record(name, "fail", _one_line(error))
        except Exception as error:  # noqa: BLE001 - a crashed check is a failed check
            self.record(name, "fail", f"{type(error).__name__}: {_one_line(error)}")
        else:
            self.record(name, "pass", detail or "")

    def exit_code(self) -> int:
        return 1 if self.failed else 0


class CheckFailed(Exception):
    pass


class NotRun(Exception):
    pass


def _one_line(error: BaseException) -> str:
    text = str(error) or type(error).__name__
    return " ".join(text.split())[:400]


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailed(message)


def _git(*args: str, root: Path = ROOT) -> str:
    return subprocess.run(["git", *args], cwd=root, check=True, capture_output=True, text=True).stdout


def _show(revision: str, path: str, root: Path = ROOT) -> bytes:
    return subprocess.run(["git", "show", f"{revision}:{path}"], cwd=root, check=True,
                          capture_output=True).stdout


def _manifest(root: Path = ROOT) -> dict:
    return json.loads((root / "agenthub.json").read_text(encoding="utf-8"))


def _manifest_at(revision: str, root: Path = ROOT) -> dict:
    """agenthub.json as committed at `revision`, never the working copy."""
    manifest = json.loads(_show(revision, "agenthub.json", root))
    _require(isinstance(manifest, dict), "agenthub.json is not an object")
    return manifest


def sha256_file(path: Path) -> str:
    return bundle._sha256_file(path)


def _object(value, what: str) -> dict:
    _require(isinstance(value, dict), f"{what} is not a JSON object")
    return value


# ---------------------------------------------------------------- preflight

def check_tree(root: Path = ROOT) -> str:
    changed = [line for line in _git("status", "--porcelain", "--untracked-files=no", root=root).splitlines() if line]
    _require(not changed, "tracked changes: " + ", ".join(line[3:] for line in changed[:5]))
    return _git("rev-parse", "HEAD", root=root).strip()


def check_versions(platform: str, root: Path = ROOT) -> str:
    manifest = _manifest(root)
    version = bundle.workspace_version(root)
    _require(manifest["version"] == version, f"agenthub.json {manifest['version']} != Cargo {version}")
    _require(manifest["source"]["tag"] == f"v{version}", f"source tag {manifest['source']['tag']} != v{version}")
    _require(manifest["source"]["type"] == "github", "the source is not a GitHub repository")
    # AgentHub refuses a manifest whose name or description exceeds its schema (agenthub.v1).
    _require(1 <= len(manifest["name"]) <= 24, f"name has {len(manifest['name'])} characters, AgentHub allows 1 to 24")
    _require(len(manifest["description"]) <= 140,
             f"description has {len(manifest['description'])} characters, AgentHub allows at most 140")
    _require(manifest["runtime"]["type"] == "binary", "the runtime is not binary")
    _require(manifest["runtime"]["attestation"] == manifest["source"]["repo"],
             "runtime.attestation differs from the source repository")
    _require(manifest["source"]["sha256"] == bundle.PLACEHOLDER, "the tagged manifest carries a source digest")
    asset = manifest["runtime"]["assets"].get(platform)
    _require(asset == {"file": bundle.asset_name(PLATFORMS[platform])}, f"no plain asset row for {platform}")
    return f"version={version} tag={manifest['source']['tag']} repo={manifest['source']['repo']}"


def tagged_commit(tag: str, root: Path = ROOT) -> str | None:
    found = subprocess.run(["git", "rev-parse", "-q", "--verify", f"refs/tags/{tag}^{{commit}}"], cwd=root,
                           capture_output=True, text=True)
    return found.stdout.strip() if found.returncode == 0 else None


def check_release_tag(release: bool, root: Path = ROOT) -> str:
    tag = _manifest(root)["source"]["tag"]
    head = _git("rev-parse", "HEAD", root=root).strip()
    tagged = tagged_commit(tag, root)
    if not release:
        raise NotRun(f"candidate build of {head}; --release requires {tag} at the built revision")
    _require(tagged is not None, f"no local tag {tag}")
    _require(tagged == head, f"{tag} is {tagged}, the build is {head}")
    return f"{tag}={head}"


def npm_cache() -> Path:
    """The npm content cache (`_cacache`) that holds the locked tarballs."""
    configured = os.environ.get("AGENTHUB_NPM_CACHE")
    return Path(configured) if configured else Path.home() / ".npm" / "_cacache"


def _applies(entry: dict, platform: str) -> bool:
    """npm's os and cpu rules for one lock entry on one declared platform (glibc on Linux)."""
    os_name, cpu = platform.split("-", 1)

    def allowed(values, value) -> bool:
        if not values:
            return True
        values = [values] if isinstance(values, str) else list(values)
        if f"!{value}" in values:
            return False
        positive = [item for item in values if not item.startswith("!")]
        return not positive or value in positive

    libc = entry.get("libc")
    return allowed(entry.get("os"), os_name) and allowed(entry.get("cpu"), cpu) and (
        os_name != "linux" or allowed(libc, "glibc"))


def _tarball(entry: dict, key: str, cache: Path) -> bytes:
    """The locked tarball from the npm content cache, checked against the lock's integrity."""
    integrity = entry.get("integrity")
    _require(isinstance(integrity, str) and integrity, f"{key} has no integrity in the lock")
    hashes = {}
    for item in integrity.split():
        algorithm, _, digest = item.partition("-")
        if algorithm in ("sha512", "sha384", "sha256") and digest:
            hashes[algorithm] = base64.b64decode(digest.split("?")[0], validate=True)
    _require(hashes, f"{key} has no usable integrity hash")
    algorithm = next(name for name in ("sha512", "sha384", "sha256") if name in hashes)
    expected = hashes[algorithm]
    path = cache / "content-v2" / algorithm / expected.hex()[:2] / expected.hex()[2:4] / expected.hex()[4:]
    _require(path.is_file(), f"the locked tarball of {key} is not in the npm cache {cache}")
    data = path.read_bytes()
    _require(hashlib.new(algorithm, data).digest() == expected, f"the cached tarball of {key} fails its integrity")
    return data


def _extract(data: bytes, key: str, destination: Path) -> int:
    """npm's layout: the tarball's first folder is the package root. Only regular files and
    folders, each path once, nothing outside the package."""
    count = 0
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tarball:
        for member in tarball:
            parts = PurePosixPath(member.name).parts
            _require(member.name and not member.name.startswith("/") and ".." not in parts,
                     f"{key} has an unsafe path {member.name!r}")
            relative = "/".join(parts[1:])
            if not relative:
                _require(member.isdir(), f"{key} has a file at its root {member.name!r}")
                continue
            _require(relative not in seen, f"{key} has two entries for {relative}")
            seen.add(relative)
            target = destination / relative
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            _require(member.isfile(), f"{key} has a link or special file {relative}")
            _require(not target.exists(), f"two locked packages write {key}/{relative}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as handle:
                shutil.copyfileobj(tarball.extractfile(member), handle)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
            count += 1
    return count


def stage_modules(platform: str, out: Path, revision: str = "HEAD", root: Path = ROOT,
                  cache: Path | None = None) -> str:
    """The sidecar's node_modules for one platform, made only from the lock at `revision` and
    the integrity-checked tarballs it names, in an empty `out`. It is what `npm ci` installs
    for that platform without development packages, and it never reads sidecar/node_modules."""
    cache = cache if cache is not None else npm_cache()
    lock = _object(json.loads(_show(revision, "sidecar/package-lock.json", root)), "the sidecar lock")
    package = _object(json.loads(_show(revision, "sidecar/package.json", root)), "sidecar/package.json")
    _require(lock.get("lockfileVersion") in (2, 3), f"lockfile version {lock.get('lockfileVersion')}")
    packages = _object(lock.get("packages"), "the lock's packages")
    top = _object(packages.get("", {}), "the lock's root entry")
    for field in ("dependencies", "optionalDependencies", "devDependencies", "peerDependencies"):
        _require(top.get(field, {}) == package.get(field, {}), f"the lock's {field} differ from package.json")
    _require(not out.exists() or not any(out.iterdir()), f"{out} is not empty")
    staged = files = 0
    for key in sorted(packages, key=lambda key: (key.count("/node_modules/"), key)):
        if not key:
            continue
        entry = _object(packages[key], key)
        _require(key.startswith("node_modules/") and ".." not in key.split("/"), f"unexpected lock entry {key}")
        _require(not entry.get("link"), f"{key} is a linked package")
        _require(not entry.get("devOptional"), f"{key} is devOptional, which the gate does not stage")
        if entry.get("dev") or entry.get("inBundle"):
            continue
        if not _applies(entry, platform):
            _require(bool(entry.get("optional")), f"{key} is locked for another platform but not optional")
            continue
        destination = out / key
        destination.mkdir(parents=True, exist_ok=True)
        files += _extract(_tarball(entry, key, cache), key, destination)
        manifest = _object(json.loads((destination / "package.json").read_text(encoding="utf-8")), key)
        # An alias (`"fs": "npm:bare-node-fs@1.0.2"`) installs another name at the key.
        name = entry.get("name", key.rsplit("node_modules/", 1)[1])
        _require(manifest.get("name") == name and manifest.get("version") == entry.get("version"),
                 f"{key} unpacks {manifest.get('name')}@{manifest.get('version')}, locked {entry.get('version')}")
        staged += 1
    runtime = out / "node_modules" / f"bare-runtime-{platform}" / "bin" / (
        "bare.exe" if platform.startswith("win32") else "bare")
    _require(runtime.is_file(), f"the lock installs no Bare runtime for {platform}")
    return f"{staged} locked packages, {files} files from integrity-checked tarballs"


def check_randomx_pin(root: Path = ROOT) -> str:
    vendor = root / "third_party" / "randomx"
    subprocess.run([sys.executable, "-I", str(vendor / "verify_vendor.py")], cwd=root, check=True,
                   capture_output=True, text=True)
    notes = (vendor / "NACRE.md").read_text(encoding="utf-8")
    for pin in (RANDOMX_RELEASE, RANDOMX_COMMIT, RANDOMX_SALT, RANDOMX_ITERATIONS):
        _require(pin in notes, f"NACRE.md lacks {pin}")
    build = (root / "crates" / "nacre-randomx" / "build.rs").read_text(encoding="utf-8")
    _require(f'#define RANDOMX_ARGON_SALT         "{RANDOMX_SALT}"' in build, "build.rs does not set the salt")
    _require(f"#define RANDOMX_PROGRAM_ITERATIONS {RANDOMX_ITERATIONS}" in build, "build.rs does not set the iterations")
    spec = (root / "spec" / "06-consensus.md").read_text(encoding="utf-8")
    _require(f"| RandomXRelease | {RANDOMX_RELEASE} |" in spec and f"| RandomXCommit | {RANDOMX_COMMIT} |" in spec,
             "spec 06 names another pin")
    return f"{RANDOMX_RELEASE} {RANDOMX_COMMIT} salt={RANDOMX_SALT} iterations={RANDOMX_ITERATIONS}"


def preflight(platform: str, release: bool, modules: Path | None) -> int:
    checks = Checks()
    checks.run("tree", lambda: f"revision={check_tree()}")
    checks.run("versions", lambda: check_versions(platform))
    checks.run("release-tag", lambda: check_release_tag(release))

    def lock():
        if modules is not None:
            return stage_modules(platform, modules)
        with tempfile.TemporaryDirectory(prefix="agenthub-modules-") as scratch:
            return stage_modules(platform, Path(scratch))

    checks.run("sidecar-lock", lock)
    checks.run("randomx-pin", check_randomx_pin)
    return checks.exit_code()


# ---------------------------------------------------------------- artifacts

def embedded(blob: bytes) -> dict:
    """The one valid payload in an executable, with its file bodies."""
    found = []
    index = blob.find(bundle.MAGIC)
    while index != -1:
        try:
            found.append(bundle.parse(blob, index))
        except Exception:  # noqa: BLE001 - any unparsable candidate is not a payload
            pass
        index = blob.find(bundle.MAGIC, index + 1)
    _require(len(found) == 1, f"expected exactly one embedded payload, found {len(found)}")
    header = found[0]
    position = header["start"] + len(bundle.MAGIC) + 4
    position += int.from_bytes(blob[header["start"] + len(bundle.MAGIC):position], "little")
    files = {}
    for item in header["files"]:
        files[item["path"]] = (blob[position:position + item["size"]], item["kind"])
        position += item["size"]
    header["bodies"] = files
    header["bytes"] = blob[header["start"]:header["end"]]
    return header


def build_receipt(payload: dict) -> dict:
    return _object(json.loads(payload["bodies"]["BUILD.json"][0]), "BUILD.json")


def image_format(blob: bytes) -> str | None:
    """The declared platform an executable image runs on, if any."""
    if blob[:4] == b"\xcf\xfa\xed\xfe" and int.from_bytes(blob[4:8], "little") == MACHO_ARM64:
        return "darwin-arm64"
    if blob[:4] == b"\x7fELF" and len(blob) > 20 and blob[4] == 2 and blob[5] == 1:
        machine = int.from_bytes(blob[18:20], "little")
        return next((p for p, m in ELF_MACHINES.items() if m == machine), None)
    if blob[:2] == b"MZ" and len(blob) > 64:
        pe = int.from_bytes(blob[60:64], "little")
        if blob[pe:pe + 4] == b"PE\0\0":
            machine = int.from_bytes(blob[pe + 4:pe + 6], "little")
            return next((p for p, m in PE_MACHINES.items() if m == machine), None)
    return None


def check_identity(platform: str, name: str, blob: bytes, payload: dict) -> dict:
    """The asset name, the image, the payload and the receipt all name one platform and
    target. Returns the receipt."""
    target = PLATFORMS[platform]
    _require(name == bundle.asset_name(target), f"{name} is not the {platform} asset name")
    _require(image_format(blob) == platform, f"{name} is not a {platform} executable")
    _require(payload.get("platform") == platform, f"the payload is for {payload.get('platform')}")
    receipt = build_receipt(payload)
    _require(receipt.get("target") == target and receipt.get("platform") == platform,
             f"the receipt names {receipt.get('target')} ({receipt.get('platform')})")
    return receipt


def receipt_expected(target: str, root: Path = ROOT) -> dict:
    """The build receipt the checkout's HEAD and the active toolchain produce now."""
    return json.loads(bundle.receipt(target, root, source="HEAD"))


def _toolchain(lines: list) -> list:
    """`rustc -vV` without its `host:` line, which names the machine that ran the compiler.
    A cross build is checked on a host of its target, so only that line may differ."""
    return [line for line in lines if not line.startswith("host: ")]


def check_receipt(payload: dict, target: str, root: Path = ROOT) -> str:
    actual = build_receipt(payload)
    expected = receipt_expected(target, root)
    for field in sorted(expected):
        found, wanted = actual.get(field), expected[field]
        if field == "rustc" and isinstance(found, list):
            found, wanted = _toolchain(found), _toolchain(wanted)
        _require(found == wanted, f"BUILD.json {field} is {found!r}, the checkout gives {wanted!r}")
    _require(set(actual) == set(expected), f"BUILD.json fields {sorted(set(actual) ^ set(expected))}")
    _require(actual["dirty"] is False, "built from a tree with tracked changes")
    host = next((line[6:] for line in actual["rustc"] if line.startswith("host: ")), "unknown")
    return f"revision={actual['revision']} target={actual['target']} {actual['rustc'][0]} built on {host}"


def check_contents(payload: dict, target: str, modules: Path, root: Path = ROOT) -> str:
    """The embedded payload is byte for byte what the packer gives for the receipt's revision
    (Nacre's own files from its objects) and the independently staged locked packages."""
    actual = build_receipt(payload)
    options = dict(revision=actual["revision"], rustc="\n".join(actual["rustc"]) + "\n",
                   node_modules=modules, source=actual["revision"])
    rebuilt = bundle.payload(target, root, **options)
    if rebuilt != payload["bytes"]:
        ours = {path: (hashlib.sha256(body).hexdigest(), kind) for path, body, kind in bundle.collect(
            target, root, **options)}
        theirs = {path: (hashlib.sha256(body).hexdigest(), kind) for path, (body, kind) in payload["bodies"].items()}
        differ = sorted(path for path in ours.keys() | theirs.keys() if ours.get(path) != theirs.get(path))
        raise CheckFailed(f"{len(differ)} payload files differ from the checkout, first {differ[:3]}")
    return f"{len(payload['bodies'])} files equal the revision and the locked packages"


def check_runtime(payload: dict, platform: str, modules: Path) -> str:
    """The bundled Bare runtime is the locked package's image for this platform, and nothing
    needs a system JS runtime."""
    suffix = ".exe" if platform.startswith("win32") else ""
    body, kind = payload["bodies"][f"sidecar/bare{suffix}"]
    locked = modules / f"bare-runtime-{platform}" / "bin" / f"bare{suffix}"
    _require(kind == "image" and body == locked.read_bytes(), "the bundled Bare is not the locked runtime")
    _require(image_format(body) == platform, f"the bundled Bare is not a {platform} image")
    addons = [path for path, (_, kind) in payload["bodies"].items() if kind == "image" and path != f"sidecar/bare{suffix}"]
    for path in addons:
        if path.endswith((".bare", ".node", ".dylib", ".so", ".dll")):
            _require(f"/prebuilds/{platform}/" in path, f"another platform's addon {path}")
            _require(image_format(payload["bodies"][path][0]) == platform, f"{path} is not a {platform} image")
    scripts = [path for path, (body, _) in payload["bodies"].items() if JS_SHEBANG.match(body)]
    # npm `bin` launchers and lifecycle scripts of dependencies name node, but the daemon
    # only runs the bundled Bare on sidecar/main.js (spec 13 §6). Any other such script is a
    # system JS dependency.
    launchers = [path for path in scripts if _package_tool(payload["bodies"], path)]
    others = sorted(set(scripts) - set(launchers))
    _require(not others, f"scripts that start a system JS runtime: {others[:3]}")
    package = json.loads(payload["bodies"]["sidecar/package.json"][0])
    _require("node" not in package.get("engines", {}), "the sidecar declares a Node engine")
    return (f"bare {hashlib.sha256(body).hexdigest()[:16]}, {len(addons)} {platform} addons, "
            f"{len(launchers)} unused npm package tools")


def _package_tool(bodies: dict, path: str) -> bool:
    """True if path is a `bin` entry or npm script of the dependency package that contains it."""
    root = bundle.package_root(path)
    if root is None:
        return False
    manifest = bodies.get(f"{root}/package.json")
    if manifest is None:
        return False
    package = json.loads(manifest[0])
    declared = package.get("bin", {})
    declared = [declared] if isinstance(declared, str) else list(declared.values()) if isinstance(declared, dict) else []
    relative = path[len(root) + 1:]
    if any(os.path.normpath(entry) == relative for entry in declared if isinstance(entry, str)):
        return True
    scripts = package.get("scripts", {})
    words = (word for command in scripts.values() if isinstance(command, str) for word in command.split())
    return any(os.path.normpath(word) == relative for word in words)


def safetensors(body: bytes) -> bool:
    """A safetensors file: a little-endian u64 header length that fits the file, then a
    complete JSON object header with at least one tensor descriptor naming a dtype."""
    if len(body) < 10:
        return False
    length = int.from_bytes(body[:8], "little")
    if not 2 <= length <= min(len(body) - 8, SAFETENSORS_HEADER):
        return False
    # The format pads the header with spaces. Accept NUL padding as well.
    header = body[8:8 + length].rstrip(b" \t\r\n\0")
    if header.lstrip(b" \t\r\n")[:1] != b"{":
        return False
    try:
        parsed = json.loads(header)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return False
    return isinstance(parsed, dict) and any(
        isinstance(value, dict) and "dtype" in value for key, value in parsed.items() if key != "__metadata__")


def check_weights(payload: dict) -> str:
    for path, (body, _) in payload["bodies"].items():
        _require(not path.lower().endswith(bundle.WEIGHT_SUFFIXES), f"model weights {path}")
        _require(not body.startswith(WEIGHT_MAGIC), f"model weights {path}")
        _require(not safetensors(body), f"model weights {path}")
    return f"{len(payload['bodies'])} files, none are weights"


def check_licenses(payload: dict, root: Path = ROOT) -> str:
    bodies = payload["bodies"]
    revision = build_receipt(payload)["revision"]
    for path, source in (*bundle.FIRST_PARTY[:4], ("SKILL.md", _manifest_at(revision, root)["skill"])):
        _require(bodies[path][0] == _show(revision, source, root), f"{path} differs from {source} at {revision}")
    notes = bodies["licenses/randomx/NACRE.md"][0].decode("utf-8")
    for pin in (RANDOMX_RELEASE, RANDOMX_COMMIT, RANDOMX_SALT, RANDOMX_ITERATIONS):
        _require(pin in notes, f"the bundled RandomX notes lack {pin}")
    return f"RandomX {RANDOMX_RELEASE} license, notes and checksums, project license, SKILL.md"


def check_third_party(payload: dict, platform: str, modules: Path) -> str:
    """Every shipped package has exactly one THIRD_PARTY.json row that matches its own
    package.json, and every row declares license terms. Shipped packages are every package
    folder in the payload, nested ones included, and the Bare runtime package."""
    bodies = payload["bodies"]
    third = _object(json.loads(bodies["licenses/THIRD_PARTY.json"][0]), "THIRD_PARTY.json")
    rows = third.get("packages")
    _require(isinstance(rows, list) and all(isinstance(row, dict) for row in rows), "THIRD_PARTY.json has no rows")
    by_path = {}
    for row in rows:
        _require(isinstance(row.get("path"), str) and row["path"] not in by_path,
                 f"THIRD_PARTY.json repeats or omits a path: {row.get('path')!r}")
        by_path[row["path"]] = row
    runtime = f"sidecar/node_modules/bare-runtime-{platform}"
    shipped = {root for root in map(bundle.package_root, bodies) if root is not None}
    missing = sorted((shipped | {runtime}) - by_path.keys())
    _require(not missing, f"shipped packages without an inventory row: {', '.join(missing[:3])}")
    extra = sorted(by_path.keys() - shipped - {runtime})
    _require(not extra, f"inventory rows for packages that do not ship: {', '.join(extra[:3])}")
    for path, row in sorted(by_path.items()):
        if path == runtime:
            manifest = (modules / f"bare-runtime-{platform}" / "package.json").read_bytes()
        else:
            _require(f"{path}/package.json" in bodies, f"{path} ships without its package.json")
            manifest = bodies[f"{path}/package.json"][0]
        data = _object(json.loads(manifest), f"{path}/package.json")
        found = (row.get("name"), row.get("version"), row.get("license"))
        _require(found == (data.get("name"), data.get("version"), bundle.declared_license(data)),
                 f"the inventory row for {path} says {found}")
    bare = [row for row in rows if not row.get("license")]
    unlicensed = sorted(f"{row['name']}@{row['version']}" for row in bare
                        if (row["name"], row["version"]) not in OWN_UNLICENSED)
    _require(not unlicensed, f"bundled packages without a declared license: {', '.join(unlicensed)}")
    own = sorted(f"{row['name']}@{row['version']}" for row in bare)
    if own:
        return f"{len(rows)} shipped packages, each with a declared license with an exception for {', '.join(own)}"
    return f"{len(rows)} shipped packages, each with a declared license"


def verify_artifact(platform: str, artifact: Path, root: Path = ROOT) -> int:
    checks = Checks()
    target = PLATFORMS[platform]
    blob = artifact.read_bytes()
    checks.run("name", lambda: _require(artifact.name == bundle.asset_name(target), f"named {artifact.name}"))
    checks.run("size", lambda: (bundle.check_size(len(blob)), f"{len(blob)} bytes < {bundle.SIZE_LIMIT}")[1])
    checks.run("image", lambda: _require(image_format(blob) == platform, f"not a {platform} executable"))
    state = {}

    def payload():
        state["payload"] = embedded(blob)
        summary = bundle.inspect_bytes(blob)
        _require(summary["platform"] == platform, f"the payload is for {summary['platform']}")
        return f"{summary['files']} files, {summary['payload_bytes']} bytes"

    checks.run("payload", payload)
    with tempfile.TemporaryDirectory(prefix="agenthub-verify-") as scratch:

        def locked():
            revision = build_receipt(state["payload"])["revision"]
            detail = stage_modules(platform, Path(scratch), revision, root)
            state["modules"] = Path(scratch) / "node_modules"
            return f"{detail} at {revision}, staged apart from the build"

        checks.run("locked-modules", lambda: locked() if "payload" in state else _skip("no payload"))
        need = lambda *keys: next((f"no {key}" for key in keys if key not in state), None)  # noqa: E731
        for name, check, keys in (
                ("receipt", lambda: check_receipt(state["payload"], target, root), ("payload",)),
                ("contents", lambda: check_contents(state["payload"], target, state["modules"], root),
                 ("payload", "modules")),
                ("runtime", lambda: check_runtime(state["payload"], platform, state["modules"]),
                 ("payload", "modules")),
                ("weights", lambda: check_weights(state["payload"]), ("payload",)),
                ("licenses", lambda: check_licenses(state["payload"], root), ("payload",)),
                ("third-party-licenses", lambda: check_third_party(state["payload"], platform, state["modules"]),
                 ("payload", "modules"))):
            checks.run(name, lambda check=check, keys=keys: _skip(need(*keys)) if need(*keys) else check())
    return checks.exit_code()


def _skip(reason: str):
    raise NotRun(reason)


def compare(platform: str, first: Path, second: Path) -> int:
    checks = Checks()
    name = bundle.asset_name(PLATFORMS[platform])

    def same():
        a, b = sha256_file(first / name), sha256_file(second / name)
        _require(a == b, f"{a} != {b}")
        return f"sha256={a}"

    checks.run("reproducible", same)
    return checks.exit_code()


# ---------------------------------------------------------------- provenance

def statement(platform: str, name: str, blob: bytes, manifest: dict | None = None, root: Path = ROOT) -> dict:
    """The in-toto statement with SLSA v1 provenance for one final digest.

    It binds the digest to the receipt the executable carries: the tagged source, the
    target, the toolchain, both lockfiles, the RandomX checksum list and the build command.
    The image, payload and receipt must all name the platform first. Windows subjects name
    packaging/windows/build.ps1, which builds them. The manifest is agenthub.json at the
    receipt's revision unless the caller passes the tagged one. The attest-release workflow has
    GitHub sign this exact subject (spec 13 §6)."""
    target = PLATFORMS[platform]
    payload = embedded(blob)
    receipt = check_identity(platform, name, blob, payload)
    manifest = manifest if manifest is not None else _manifest_at(receipt["revision"], root)
    repo = manifest["runtime"]["attestation"]
    tag = manifest["source"]["tag"]
    if platform.startswith("win32"):
        script, command = "packaging/windows/build.ps1", ["pwsh", "-File", "packaging/windows/build.ps1",
                                                          "-Target", target]
    else:
        script, command = "ci/agenthub.sh", ["ci/agenthub.sh", platform]
    files = {"Cargo.lock": "cargo_lock_sha256", "sidecar/package-lock.json": "sidecar_lock_sha256",
             "third_party/randomx/SHA256SUMS": "randomx_sha256sums_sha256",
             "rust-toolchain.toml": "rust_toolchain_sha256"}
    return {
        "_type": STATEMENT,
        "subject": [{"name": name, "digest": {"sha256": hashlib.sha256(blob).hexdigest()}}],
        "predicateType": SLSA,
        "predicate": {
            "buildDefinition": {
                "buildType": f"https://github.com/{repo}/blob/{tag}/{script}",
                "externalParameters": {
                    "repository": f"https://github.com/{repo}",
                    "ref": f"refs/tags/{tag}",
                    "platform": platform,
                    "target": target,
                    "command": command,
                },
                "internalParameters": {"rustc": receipt["rustc"], "version": receipt["version"],
                                       "payload_sha256": hashlib.sha256(payload["bytes"]).hexdigest()},
                "resolvedDependencies": [
                    {"uri": f"git+https://github.com/{repo}@refs/tags/{tag}",
                     "digest": {"gitCommit": receipt["revision"]}},
                    *({"uri": f"git+https://github.com/{repo}@{receipt['revision']}#{path}",
                       "digest": {"sha256": receipt[field]}} for path, field in files.items()),
                ],
            },
            "runDetails": {"builder": {"id": f"https://github.com/{repo}/blob/{receipt['revision']}/{script}"},
                           "metadata": {"invocationId": f"{platform}-{receipt['revision']}"}},
        },
    }


def write_provenance(platform: str, artifact: Path, out: Path) -> int:
    checks = Checks()

    def write():
        document = statement(platform, artifact.name, artifact.read_bytes())
        out.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        return f"{out.name} subject sha256={document['subject'][0]['digest']['sha256']}"

    checks.run("provenance-statement", write)
    return checks.exit_code()


def check_statement(platform: str, artifact: Path, document, root: Path = ROOT) -> str:
    _object(document, "the statement")
    _require(document.get("_type") == STATEMENT and document.get("predicateType") == SLSA, "not an SLSA v1 statement")
    blob = artifact.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    _require(document.get("subject") == [{"name": artifact.name, "digest": {"sha256": digest}}],
             "the subject is another file or digest")
    _require(document == statement(platform, artifact.name, blob, root=root),
             "the statement differs from the executable's receipt or the manifest")
    revision = build_receipt(embedded(blob))["revision"]
    _require(revision == _git("rev-parse", "HEAD", root=root).strip(), f"built from {revision}, not this checkout")
    return f"sha256={digest} revision={revision}"


def gh_attestation(artifact: Path, manifest: dict, revision: str, signed: Path | None) -> str:
    argv = ["gh", "attestation", "verify", str(artifact), "--repo", manifest["runtime"]["attestation"],
            "--source-ref", f"refs/tags/{manifest['source']['tag']}", "--source-digest", revision,
            "--predicate-type", SLSA, "--format", "json"]
    if signed is not None:
        argv += ["--bundle", str(signed)]
    result = subprocess.run(argv, capture_output=True, text=True)
    _require(result.returncode == 0, f"gh attestation verify: {result.stderr.strip()[:300]}")
    return f"signed for {manifest['runtime']['attestation']} at {revision}"


def verify_provenance(platform: str, artifact: Path, statement_path: Path, release: bool, signed: Path | None) -> int:
    checks = Checks()
    checks.run("provenance", lambda: check_statement(platform, artifact,
                                                     json.loads(statement_path.read_text(encoding="utf-8"))))

    def attestation():
        if not release:
            raise NotRun("the signed GitHub attestation is verified with --release")
        revision = build_receipt(embedded(artifact.read_bytes()))["revision"]
        return gh_attestation(artifact, _manifest_at(revision), revision, signed)

    checks.run("attestation", attestation)
    return checks.exit_code()


# ---------------------------------------------------------------- one gate run

def expected_checks(kind: str, platform: str) -> list[str]:
    """Every check one gate run must report."""
    if kind == "build":
        return [*PREFLIGHT, *BUILDS, *ARTIFACT, *PROVENANCE, *RUNTIME]
    if kind == "check":
        runtime = RUNTIME if platform in UNIX else ()
        return [*PREFLIGHT, *ARTIFACT, *PROVENANCE, *runtime]
    raise CheckFailed(f"unknown run kind {kind}")


def parse_results(text: str) -> dict:
    checks = {}
    for line in text.splitlines():
        match = re.match(r"status=(pass|fail|not run) check=(\S+)", line)
        if match:
            name, status = match.group(2), match.group(1)
            # A check reported twice keeps its worst status.
            order = {"pass": 0, "not run": 1, "fail": 2}
            if order[status] >= order.get(checks.get(name), -1):
                checks[name] = status
    return checks


def summary(results: Path, platform: str, kind: str, release: bool, artifact: Path | None,
            digest: str | None) -> int:
    """The JSON summary line of one run. Exit 1 if a check failed or never reported, 3 if a
    required check did not run, else 0. With an artifact, also its results record."""
    checks = parse_results(results.read_text(encoding="utf-8"))
    if artifact is not None and digest:
        now = sha256_file(artifact) if artifact.is_file() else None
        if now != digest:
            checks["artifact-unchanged"] = "fail"
    expected = expected_checks(kind, platform)
    missing = sorted(name for name in expected if name not in checks)
    failed = sorted(name for name, status in checks.items() if status == "fail")
    skipped = sorted(name for name, status in checks.items() if status == "not run"
                     and (release or name not in RELEASE_ONLY))
    document = {"platform": platform, "target": PLATFORMS[platform], "kind": kind, "release": release,
                "checks": checks, "failed": len(failed), "missing": missing, "not_run": skipped}
    if artifact is not None and digest:
        document.update(artifact=artifact.name, path=str(artifact), sha256=digest, size=artifact.stat().st_size
                        if artifact.is_file() else None)
        record = artifact.with_name(f"{artifact.name}.results-{kind}.json")
        record.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(document, sort_keys=True), flush=True)
    return 1 if failed or missing else 3 if skipped else 0


# ---------------------------------------------------------------- release

def _records(path: Path, digest: str) -> tuple[dict, list[str]]:
    """The checks of every results record beside the asset that names its digest. Windows
    verify.ps1 summaries count as `windows/<check>`."""
    checks, notes = {}, []
    for record in sorted(path.parent.glob(f"{path.name}.results-*.json")):
        document = _object(json.loads(record.read_text(encoding="utf-8")), record.name)
        kind = record.name[len(path.name) + len(".results-"):-len(".json")]
        if document.get("sha256") != digest:
            notes.append(f"{record.name} is for another digest")
            continue
        rows = _object(document.get("checks"), f"{record.name} checks")
        prefix = "windows/" if kind == "windows" else ""
        # Any failure wins, then any pass. An unknown status counts as a failure.
        rank = {"not run": 0, "pass": 1}
        for name, status in rows.items():
            key = prefix + name
            if rank.get(status, 2) > rank.get(checks.get(key), -1):
                checks[key] = status if status in rank else "fail"
    return checks, notes


def required_results(platform: str, release: bool) -> list[str]:
    """The checks that must pass for one release asset."""
    names = [*PREFLIGHT, *ARTIFACT, *PROVENANCE]
    if platform in UNIX:
        names += [*BUILDS, *RUNTIME]
    else:
        names += [f"windows/{name}" for name in WINDOWS_VERIFY]
    if not release:
        names = [name for name in names if name not in RELEASE_ONLY]
    return names


def check_results(path: Path, platform: str, digest: str, release: bool) -> str:
    checks, notes = _records(path, digest)
    failed = sorted(name for name, status in checks.items() if status == "fail")
    _require(not failed, f"{path.name} failed {', '.join(failed[:4])}")
    lacking = [name for name in required_results(platform, release) if checks.get(name) != "pass"]
    _require(not lacking, f"{path.name} has no passing result for {', '.join(lacking[:4])}"
             + (f" ({'; '.join(notes)})" if notes else ""))
    return f"{len(checks)} passing checks for sha256={digest}"


def _canonical(name: str) -> bool:
    parts = name.split("/")
    return bool(name) and not name.startswith("/") and all(part not in ("", ".", "..") for part in parts)


def check_source_archive(data: bytes, revision: str, root: Path = ROOT) -> str:
    """The tagged source archive holds exactly the tree `git archive` gives for the revision:
    one top folder, each path once in canonical form, and no other entry at its root."""
    expected = {}
    with tarfile.open(fileobj=io.BytesIO(subprocess.run(["git", "archive", "--format=tar", revision], cwd=root,
                                                        check=True, capture_output=True).stdout)) as tagged:
        for member in tagged:
            if member.isdir():
                continue
            body = tagged.extractfile(member).read() if member.isfile() else member.linkname.encode()
            expected[member.name] = (member.type, member.mode & 0o111, hashlib.sha256(body).hexdigest())
        # tarfile reads the global pax header with the first member.
        _require(tagged.pax_headers.get("comment") == revision, "git archive names another commit")
    actual = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as source:
        prefix = None
        seen = set()
        for member in source:
            name = member.name[:-1] if member.isdir() and member.name.endswith("/") else member.name
            _require(_canonical(name), f"a noncanonical member path {member.name!r}")
            _require(name not in seen, f"the archive repeats {name}")
            seen.add(name)
            top, _, rest = name.partition("/")
            _require(prefix is None or top == prefix, f"the archive has a second top folder {top!r}")
            prefix = top
            if not rest:
                _require(member.isdir(), f"a non-folder entry {name!r} at the archive root")
                continue
            if member.isdir():
                continue
            _require(member.isfile() or member.issym(), f"{name} is neither a file nor a link")
            body = source.extractfile(member).read() if member.isfile() else member.linkname.encode()
            actual[rest] = (member.type, member.mode & 0o111, hashlib.sha256(body).hexdigest())
        _require(prefix is not None, "the archive is empty")
        _require(source.pax_headers.get("comment") == revision, "the archive names another commit")
    differ = sorted(name for name in expected.keys() | actual.keys() if expected.get(name) != actual.get(name))
    _require(not differ, f"{len(differ)} paths differ from {revision}, first {differ[:3]}")
    return f"{len(actual)} files equal {revision}"


def release(out: Path, source_archive: Path, dists: list[Path], allow_missing: bool, release_mode: bool = False,
            tag: str | None = None, root: Path = ROOT) -> int:
    """The detached manifest from the tagged agenthub.json, every verified asset digest and the
    source digest. Every input must name the commit the release tag resolves to."""
    checks = Checks()
    state = {}

    def tagged():
        _require(not (allow_missing and release_mode), "--allow-missing is for dry runs only")
        name = tag or _manifest(root)["source"]["tag"]
        commit = tagged_commit(name, root)
        _require(commit is not None, f"no local tag {name}")
        manifest = _manifest_at(commit, root)
        _require(manifest["source"]["tag"] == name, f"{name} carries a manifest for {manifest['source']['tag']}")
        _require(name == f"v{manifest['version']}", f"{name} is not v{manifest['version']}")
        state.update(tag=name, commit=commit, manifest=manifest)
        return f"{name}={commit}"

    checks.run("release-tag", tagged)

    def artifacts():
        declared = {asset["file"]: platform for platform, asset in state["manifest"]["runtime"]["assets"].items()}
        found = {}
        for directory in dists:
            _require(directory.is_dir(), f"{directory} is not a dist folder")
            for path in sorted(directory.iterdir()):
                if path.name in declared and path.is_file():
                    _require(path.name not in found, f"two copies of {path.name}")
                    found[path.name] = path
        missing = sorted(declared.keys() - found.keys())
        _require(not missing or allow_missing, f"no artifact for {', '.join(missing)}")
        state["found"] = {name: (declared[name], path) for name, path in found.items()}
        return f"{len(found)} of {len(declared)} declared assets" + (f", missing {missing}" if missing else "")

    checks.run("assets", lambda: artifacts() if "manifest" in state else _skip("no release tag"))
    verified = {}
    for name, (platform, path) in sorted(state.get("found", {}).items()):

        def asset(name=name, platform=platform, path=path):
            blob = path.read_bytes()
            digest = hashlib.sha256(blob).hexdigest()
            bundle.check_size(len(blob))
            payload = embedded(blob)
            receipt = check_identity(platform, name, blob, payload)
            _require(receipt["revision"] == state["commit"], f"{name} was built from {receipt['revision']}")
            statement_path = path.with_name(f"{name}.intoto.json")
            _require(statement_path.is_file(), f"no provenance statement for {name}")
            document = json.loads(statement_path.read_text(encoding="utf-8"))
            _require(document == statement(platform, name, blob, state["manifest"], root),
                     f"the statement for {name} does not match it")
            detail = check_results(path, platform, digest, release_mode)
            if release_mode:
                signed = path.with_name(f"{name}.sigstore.json")
                gh_attestation(path, state["manifest"], state["commit"], signed if signed.is_file() else None)
            verified[name] = digest
            return f"{detail}, {len(blob)} bytes" + (", attested" if release_mode else "")

        checks.run(f"asset:{name}", asset)

    def source():
        data = source_archive.read_bytes()
        detail = check_source_archive(data, state["commit"], root)
        state["source"] = hashlib.sha256(data).hexdigest()
        return f"{detail}, sha256={state['source']}"

    checks.run("source-archive", lambda: source() if "commit" in state else _skip("no release tag"))

    def detached():
        _require(set(verified) == set(state["found"]), "not every asset was verified")
        changed = [name for name, digest in verified.items() if sha256_file(state["found"][name][1]) != digest]
        _require(not changed, f"changed after verification: {', '.join(changed)}")
        _require(sha256_file(source_archive) == state["source"], "the source archive changed after verification")
        manifest = state["manifest"]
        view = json.loads(json.dumps(manifest))
        view["runtime"]["assets"] = {platform: asset for platform, asset in manifest["runtime"]["assets"].items()
                                     if asset["file"] in verified}
        _require(allow_missing or view == manifest, "a declared asset is missing")
        released = bundle.release_manifest(view, verified, state["source"])
        restored = json.loads(json.dumps(released))
        for asset in restored["runtime"]["assets"].values():
            del asset["sha256"]
        restored["source"]["sha256"] = bundle.PLACEHOLDER
        _require(restored == view, "the detached manifest drifts from the tagged one")
        try:
            with out.open("x", encoding="utf-8") as handle:
                handle.write(json.dumps(released, indent=2) + "\n")
        except FileExistsError:
            raise CheckFailed(f"{out} already exists") from None
        return f"{out} with {len(verified)} asset digests from {state['tag']}"

    ready = "source" in state and checks.failed == 0
    checks.run("release-manifest", lambda: detached() if ready else _skip("an input failed"))
    return checks.exit_code()


# ---------------------------------------------------------------- sandbox

def _routes() -> list[str]:
    """Linux: every IPv4 and IPv6 route, address and interface that is not loopback."""
    found = []
    try:
        lines = Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
    except FileNotFoundError:
        lines = []
    found += [f"IPv4 route via {line.split()[0]}" for line in lines if line.split() and line.split()[0] != "lo"]
    for name, column in (("/proc/net/ipv6_route", -1), ("/proc/net/if_inet6", -1)):
        try:
            rows = Path(name).read_text(encoding="ascii").splitlines()
        except FileNotFoundError:
            continue
        found += [f"IPv6 {'route via' if 'route' in name else 'address on'} {row.split()[column]}"
                  for row in rows if row.split() and row.split()[column] != "lo"]
    found += [f"interface {interface}" for _, interface in socket.if_nameindex() if interface != "lo"]
    return sorted(set(found))


def sandbox_probe(confined: bool = False) -> int:
    """Outbound sends to non-loopback IPv4 and IPv6 addresses fail at once with a refusal.
    With --confined (a Linux runner with no wrapper) the namespace must also show no route,
    address or interface beyond loopback."""
    checks = Checks()

    def probe():
        if confined:
            _require(sys.platform.startswith("linux"), "--confined is only evidence on Linux")
            others = _routes()
            _require(not others, f"not loopback-only: {', '.join(others[:4])}")
        for family, address in PROBES:
            try:
                udp = socket.socket(family, socket.SOCK_DGRAM)
            except OSError as error:
                _require(error.errno in REFUSED, f"{family.name} socket failed with {error}")
                continue
            with udp:
                try:
                    udp.sendto(b"", address)
                except OSError as error:
                    _require(error.errno in REFUSED, f"{family.name} datagram failed with {error}")
                else:
                    raise CheckFailed(f"a non-loopback {family.name} datagram left this process")
            with socket.socket(family, socket.SOCK_STREAM) as tcp:
                tcp.settimeout(2)
                try:
                    tcp.connect(address)
                except OSError as error:
                    _require(error.errno in REFUSED, f"{family.name} connection failed with {error!r}")
                else:
                    raise CheckFailed(f"a non-loopback {family.name} connection opened")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as local:
            local.bind(("127.0.0.1", 0))
        return "non-loopback IPv4 and IPv6 sends refused, loopback binds allowed" + (
            ", no route, address or interface beyond loopback" if confined else "")

    checks.run("sandbox", probe)
    return checks.exit_code()


def redact(source, sink) -> None:
    """Copy lines with every credential masked."""
    for line in iter(source.readline, b""):
        line = LABELLED.sub(lambda match: match.group(1) + b"[redacted]", line)
        sink.write(SECRET.sub(b"[redacted]", line))
        sink.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    platforms = sorted(PLATFORMS)
    p = commands.add_parser("preflight")
    p.add_argument("--platform", required=True, choices=platforms)
    p.add_argument("--release", action="store_true")
    p.add_argument("--modules", type=Path)
    m = commands.add_parser("stage-modules")
    m.add_argument("--platform", required=True, choices=platforms)
    m.add_argument("--out", required=True, type=Path)
    c = commands.add_parser("compare")
    c.add_argument("--platform", required=True, choices=platforms)
    c.add_argument("first", type=Path)
    c.add_argument("second", type=Path)
    v = commands.add_parser("verify-artifact")
    v.add_argument("--platform", required=True, choices=platforms)
    v.add_argument("--artifact", required=True, type=Path)
    s = commands.add_parser("provenance")
    s.add_argument("--platform", required=True, choices=platforms)
    s.add_argument("--artifact", required=True, type=Path)
    s.add_argument("--out", required=True, type=Path)
    q = commands.add_parser("verify-provenance")
    q.add_argument("--platform", required=True, choices=platforms)
    q.add_argument("--artifact", required=True, type=Path)
    q.add_argument("--statement", required=True, type=Path)
    q.add_argument("--release", action="store_true")
    q.add_argument("--bundle", type=Path)
    u = commands.add_parser("summary")
    u.add_argument("--results", required=True, type=Path)
    u.add_argument("--platform", required=True, choices=platforms)
    u.add_argument("--kind", required=True, choices=["build", "check"])
    u.add_argument("--release", required=True, choices=["0", "1"])
    u.add_argument("--artifact", type=Path)
    u.add_argument("--digest")
    r = commands.add_parser("release")
    r.add_argument("--out", required=True, type=Path)
    r.add_argument("--source-archive", required=True, type=Path)
    r.add_argument("--release", action="store_true")
    r.add_argument("--tag")
    r.add_argument("--allow-missing", action="store_true", help="a partial manifest for a dry run")
    r.add_argument("dists", nargs="+", type=Path)
    b = commands.add_parser("sandbox-probe")
    b.add_argument("--confined", action="store_true")
    commands.add_parser("redact")
    d = commands.add_parser("digest")
    d.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    if args.command == "preflight":
        return preflight(args.platform, args.release, args.modules)
    if args.command == "stage-modules":
        checks = Checks()
        checks.run("sidecar-lock", lambda: stage_modules(args.platform, args.out))
        return checks.exit_code()
    if args.command == "compare":
        return compare(args.platform, args.first, args.second)
    if args.command == "verify-artifact":
        return verify_artifact(args.platform, args.artifact)
    if args.command == "provenance":
        return write_provenance(args.platform, args.artifact, args.out)
    if args.command == "verify-provenance":
        return verify_provenance(args.platform, args.artifact, args.statement, args.release, args.bundle)
    if args.command == "summary":
        return summary(args.results, args.platform, args.kind, args.release == "1", args.artifact, args.digest)
    if args.command == "release":
        return release(args.out, args.source_archive, args.dists, args.allow_missing, args.release, args.tag)
    if args.command == "redact":
        redact(sys.stdin.buffer, sys.stdout.buffer)
        return 0
    if args.command == "digest":
        print(sha256_file(args.file))
        return 0
    return sandbox_probe(args.confined)


if __name__ == "__main__":
    sys.exit(main())
