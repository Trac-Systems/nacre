"""Build and check the single-executable AgentHub release of nacre.

The release executable embeds one runtime payload (see crates/nacre/src/bundle.rs):

    MAGIC | header length (u32 LE) | header JSON | file bodies in header order

The payload holds the sidecar runtime for one target (Bare, main.js, sources, vendor tree and node_modules with
only that target's native addons), the licenses including RandomX, the pinned build receipt and the agent
manual SKILL.md. It never holds model weights.

Commands (all paths are explicit; nothing here publishes or signs):

    payload  --target T --out FILE          write the deterministic payload for T
    build    --target T [--out-dir DIR] [--node-modules DIR] [--source-revision REV]
                                            payload, then the release executable with the payload linked in.
                                            --node-modules packs that installed tree instead of
                                            sidecar/node_modules; --source-revision packs Nacre's own files
                                            from that commit's objects instead of the working tree
    inspect  --artifact FILE                find, parse and verify the embedded payload; print its summary
    check-size FILE                         exit 0 only if FILE is strictly below 200 MiB
    release-manifest --artifacts DIR --out FILE [--source-sha256 HEX]
                                            the detached agenthub.json with every asset digest filled in

`build.ps1` and `verify.ps1` in packaging/windows run these commands on Windows.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

MAGIC = b"NACRE-BUNDLE-V1\n"
FORMAT = 1
SIZE_LIMIT = 200 * 1024 * 1024  # strictly below: 209,715,199 passes, 209,715,200 fails
MAX_FILES = 50_000
PLACEHOLDER = "TO_BE_FILLED_BY_REGISTRY_BUILD"

ROOT = Path(__file__).resolve().parents[1]

# Rust target -> (AgentHub platform key and Bare runtime package suffix, executable suffix)
TARGETS = {
    "aarch64-apple-darwin": ("darwin-arm64", ""),
    "aarch64-unknown-linux-gnu": ("linux-arm64", ""),
    "x86_64-unknown-linux-gnu": ("linux-x64", ""),
    "aarch64-pc-windows-msvc": ("win32-arm64", ".exe"),
    "x86_64-pc-windows-msvc": ("win32-x64", ".exe"),
}

# Model weights never enter the payload.
WEIGHT_SUFFIXES = (".safetensors", ".gguf", ".ggml", ".pt", ".pth", ".ckpt", ".onnx", ".npz", ".h5", ".tflite")
# Files the platform loader maps for execution: programs and native addons.
IMAGE_SUFFIXES = (".exe", ".dll", ".bare", ".node", ".dylib", ".so")
SIDECAR_TOP = ("main.js", "package.json")
SIDECAR_TREES = ("src", "vendor", "node_modules")
PATH_COMPONENT = re.compile(r"[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,127}")
DEVICE_NAME = re.compile(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", re.IGNORECASE | re.ASCII)
# Static ES module imports from the entry script.
ENTRY_IMPORT = re.compile(rb"""^\s*import\s+(?:[^;'"]*?\s+from\s+)?['"]([^'"]+)['"]""", re.MULTILINE)


class BundleError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    path: str  # slash path inside the payload
    source: Path
    kind: str  # "file" or "image"


class Tree:
    """Nacre's own payload inputs: the working tree, or the objects of one git revision.

    With a revision, only files tracked there are packed and their bytes come from the
    commit, so untracked or changed working files never enter the payload."""

    def __init__(self, root: Path, source: str | None = None):
        self.root = root
        self.source = source
        self.blobs: dict[str, tuple[str, str, str]] = {}
        if source is not None:
            listing = subprocess.run(["git", "ls-tree", "-r", "-z", "--full-tree", source], cwd=root, check=True,
                                     capture_output=True).stdout
            for record in listing.split(b"\0"):
                if record:
                    meta, path = record.split(b"\t", 1)
                    mode, kind, oid = meta.decode().split()
                    self.blobs[path.decode("utf-8")] = (mode, kind, oid)

    def read(self, relative: str) -> bytes:
        if self.source is None:
            return (self.root / relative).read_bytes()
        entry = self.blobs.get(relative)
        if entry is None:
            raise BundleError(f"{relative} is not tracked at {self.source}")
        mode, kind, oid = entry
        if kind != "blob" or mode not in ("100644", "100755"):
            raise BundleError(f"refusing a link or special file: {relative}")
        return subprocess.run(["git", "cat-file", "blob", oid], cwd=self.root, check=True,
                              capture_output=True).stdout

    def files(self, tree: str, platform: str) -> list[tuple[str, str]]:
        """(payload path, relative path) of every file below the sidecar folder `tree`."""
        if self.source is None:
            return [(entry.path, entry.source.relative_to(self.root).as_posix())
                    for entry in _walk(self.root / "sidecar" / tree, f"sidecar/{tree}", platform)]
        prefix = f"sidecar/{tree}/"
        found = []
        for relative in sorted(path for path in self.blobs if path.startswith(prefix)):
            parts = relative[len(prefix):].split("/")
            # The walk's rules: no dot entries, and of the folders no other target's
            # prebuilds and no Bare runtime package.
            folders = list(zip(parts[:-2], parts[1:-1]))
            if any(part.startswith(".") for part in parts) or any(
                    parent == "prebuilds" and name != platform or parent == "node_modules"
                    and name.startswith("bare-runtime-") for parent, name in folders):
                continue
            found.append((relative, relative))
        return found


def asset_name(target: str) -> str:
    platform, suffix = TARGETS[target]
    return f"nacre-{platform}{suffix}"


def _kind(name: str) -> str:
    return "image" if name.lower().endswith(IMAGE_SUFFIXES) else "file"


def _check_name(relative: str) -> None:
    if relative.lower().endswith(WEIGHT_SUFFIXES):
        raise BundleError(f"refusing model weights in the payload: {relative}")
    parts = relative.split("/")
    if len(relative) > 400 or len(parts) > 24 or any(
        not PATH_COMPONENT.fullmatch(part) or part.endswith(".") or DEVICE_NAME.fullmatch(part.split(".")[0])
        for part in parts
    ):
        raise BundleError(f"invalid payload path: {relative}")


def _walk_error(error: OSError) -> None:
    raise BundleError(f"cannot walk sidecar tree: {error}") from error


def _walk(base: Path, prefix: str, platform: str) -> list[Entry]:
    """Regular files below base, skipping dot entries, other targets' prebuilds and Bare runtime packages."""
    entries = []
    for current, directories, files in os.walk(base, followlinks=False, onerror=_walk_error):
        here = Path(current)
        relative_dir = here.relative_to(base).as_posix()
        keep = []
        for name in sorted(directories):
            path = here / name
            if name.startswith("."):
                continue
            if path.is_symlink():
                raise BundleError(f"refusing a linked directory: {path}")
            if here.name == "prebuilds" and name != platform:
                continue
            if here.name == "node_modules" and name.startswith("bare-runtime-"):
                continue
            keep.append(name)
        directories[:] = keep
        for name in sorted(files):
            if name.startswith("."):
                continue
            path = here / name
            if path.is_symlink() or not path.is_file():
                raise BundleError(f"refusing a link or special file: {path}")
            relative = name if relative_dir == "." else f"{relative_dir}/{name}"
            entries.append(Entry(f"{prefix}/{relative}", path, _kind(name)))
    return entries


def package_root(path: str) -> str | None:
    """The package folder of a payload path below sidecar/node_modules, nested packages
    included: .../node_modules/<name> or .../node_modules/@scope/<name>."""
    parts = path.split("/")
    if parts[:2] != ["sidecar", "node_modules"]:
        return None
    index = max(i for i, part in enumerate(parts) if part == "node_modules")
    depth = 3 if index + 1 < len(parts) and parts[index + 1].startswith("@") else 2
    if index + depth >= len(parts):
        return None
    return "/".join(parts[:index + depth])


def declared_license(data: dict):
    value = data.get("license")
    if isinstance(value, dict):
        value = value.get("type")
    if not value and isinstance(data.get("licenses"), list):
        types = [item.get("type") if isinstance(item, dict) else item for item in data["licenses"]]
        value = " OR ".join(item for item in types if isinstance(item, str) and item) or None
    return value if isinstance(value, str) and value else None


def _third_party(files: list[tuple[str, bytes, str]], node_modules: Path, platform: str) -> bytes:
    """One row per shipped package: every package folder with files in the payload, nested
    ones included, and the Bare runtime package whose binary ships as sidecar/bare."""
    bodies = {path: body for path, body, _ in files}
    roots = sorted({root for root in map(package_root, bodies) if root is not None})
    packages = []
    for root in roots:
        manifest = bodies.get(f"{root}/package.json")
        data = json.loads(manifest) if manifest is not None else {}
        packages.append({"name": data.get("name"), "version": data.get("version"),
                         "license": declared_license(data), "path": root})
    runtime = node_modules / f"bare-runtime-{platform}" / "package.json"
    data = json.loads(runtime.read_text(encoding="utf-8")) if runtime.is_file() else {}
    packages.append({"name": data.get("name"), "version": data.get("version"),
                     "license": declared_license(data), "path": f"sidecar/node_modules/bare-runtime-{platform}"})
    packages.sort(key=lambda package: package["path"].encode())
    return (json.dumps({"packages": packages}, indent=1, sort_keys=True) + "\n").encode()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _command(argv: list[str], cwd: Path = ROOT) -> str:
    return subprocess.run(argv, cwd=cwd, check=True, capture_output=True, text=True).stdout


def workspace_version(root: Path = ROOT, tree: Tree | None = None) -> str:
    in_workspace = False
    text = (tree or Tree(root)).read("Cargo.toml").decode("utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_workspace = stripped == "[workspace.package]"
        elif in_workspace and stripped.startswith("version"):
            return stripped.split("=", 1)[1].strip().strip('"')
    raise BundleError("no [workspace.package] version in Cargo.toml")


def receipt(target: str, root: Path = ROOT, *, revision: str | None = None, rustc: str | None = None,
            source: str | None = None) -> bytes:
    """The pinned build record: revision, toolchain, locks and the vendored RandomX pin.
    With `source`, the version and lock digests come from that commit's objects."""
    platform, _ = TARGETS[target]
    tree = Tree(root, source)
    if revision is None:
        revision = _command(["git", "rev-parse", f"{source or 'HEAD'}^{{commit}}"], root).strip()
        dirty = bool(_command(["git", "status", "--porcelain", "--untracked-files=no"], root).strip())
    else:
        dirty = False
    rustc = rustc if rustc is not None else _command(["rustc", "-vV"], root)

    def digest(relative: str) -> str:
        return hashlib.sha256(tree.read(relative)).hexdigest()

    record = {
        "format": FORMAT,
        "target": target,
        "platform": platform,
        "version": workspace_version(root, tree),
        "revision": revision,
        # Tracked changes beyond the revision make the build unattributable.
        "dirty": dirty,
        "rustc": [line for line in rustc.splitlines() if line.strip()],
        "cargo_lock_sha256": digest("Cargo.lock"),
        "sidecar_lock_sha256": digest("sidecar/package-lock.json"),
        "randomx_sha256sums_sha256": digest("third_party/randomx/SHA256SUMS"),
        "rust_toolchain_sha256": digest("rust-toolchain.toml"),
    }
    return (json.dumps(record, indent=1, sort_keys=True) + "\n").encode()


# Nacre's own payload files outside the sidecar folders: (payload path, checkout path).
FIRST_PARTY = (
    ("licenses/LICENSE", "LICENSE"),
    ("licenses/randomx/LICENSE", "third_party/randomx/LICENSE"),
    ("licenses/randomx/NACRE.md", "third_party/randomx/NACRE.md"),
    ("licenses/randomx/SHA256SUMS", "third_party/randomx/SHA256SUMS"),
    ("SKILL.md", "SKILL.md"),
)


def collect(target: str, root: Path = ROOT, *, node_modules: Path | None = None, source: str | None = None,
            **receipt_options) -> list[tuple[str, bytes, str]]:
    """Every payload file as (path, bytes, kind), sorted by path.

    `node_modules` packs that installed dependency tree instead of sidecar/node_modules.
    `source` packs Nacre's own files from that git revision instead of the working tree."""
    if target not in TARGETS:
        raise BundleError(f"unknown target {target}")
    platform, suffix = TARGETS[target]
    tree = Tree(root, source)
    node_modules = node_modules if node_modules is not None else root / "sidecar" / "node_modules"
    if not node_modules.is_dir():
        raise BundleError("sidecar/node_modules is missing; run npm ci in sidecar first")
    bare = node_modules / f"bare-runtime-{platform}" / "bin" / f"bare{suffix}"
    if not bare.is_file() or bare.is_symlink():
        raise BundleError(f"the Bare runtime for {platform} is missing: {bare}")
    entries = [Entry(f"sidecar/bare{suffix}", bare, "image")]
    entries += _walk(node_modules, "sidecar/node_modules", platform)
    own = [(f"sidecar/{name}", f"sidecar/{name}") for name in SIDECAR_TOP]
    for folder in SIDECAR_TREES:
        if folder != "node_modules":
            own += tree.files(folder, platform)
    own += list(FIRST_PARTY)
    check_paths([entry.path for entry in entries] + [path for path, _ in own]
                + ["licenses/THIRD_PARTY.json", "BUILD.json"])
    files = [(entry.path, entry.source.read_bytes(), entry.kind) for entry in entries]
    files += [(path, tree.read(relative), _kind(path)) for path, relative in own]
    files.append(("licenses/THIRD_PARTY.json", _third_party(files, node_modules, platform), "file"))
    files.append(("BUILD.json", receipt(target, root, source=source, **receipt_options), "file"))
    files.sort(key=lambda item: item[0].encode())
    return files


def check_paths(paths: list[str]) -> None:
    """Refuse names that alias on case-insensitive volumes, and a file also used as a directory."""
    if len(paths) > MAX_FILES:
        raise BundleError("too many payload files")
    files: set[str] = set()
    directories: set[str] = set()
    for path in paths:
        _check_name(path)
        folded = path.lower()
        if folded in files:
            raise BundleError("payload paths collide case-insensitively")
        files.add(folded)
        parts = folded.split("/")
        directories.update("/".join(parts[:depth]) for depth in range(1, len(parts)))
    if files & directories:
        raise BundleError("payload paths collide case-insensitively")


def pack(platform: str, version: str, files: list[tuple[str, bytes, str]]) -> bytes:
    header = {
        "format": FORMAT,
        "platform": platform,
        "version": version,
        "files": [{"path": path, "size": len(body), "sha256": hashlib.sha256(body).hexdigest(), "kind": kind}
                  for path, body, kind in files],
    }
    encoded = json.dumps(header, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return MAGIC + struct.pack("<I", len(encoded)) + encoded + b"".join(body for _, body, _ in files)


def payload(target: str, root: Path = ROOT, **options) -> bytes:
    platform, _ = TARGETS[target]
    version = workspace_version(root, Tree(root, options.get("source")))
    return pack(platform, version, collect(target, root, **options))


def _entry_imports(source: bytes) -> list[str]:
    required = []
    for raw in ENTRY_IMPORT.findall(source):
        module = raw.decode("utf-8")
        if module.startswith("./"):
            required.append(f"sidecar/{module[2:]}")
        elif ":" not in module:
            parts = module.split("/")
            package = "/".join(parts[:2]) if module.startswith("@") else parts[0]
            required.append(f"sidecar/node_modules/{package}/package.json")
    return required


def parse(blob: bytes, offset: int = 0) -> dict:
    """Parse and verify one payload starting at offset."""
    if blob[offset:offset + len(MAGIC)] != MAGIC:
        raise BundleError("no payload marker")
    start = offset + len(MAGIC)
    if len(blob) < start + 4:
        raise BundleError("truncated payload")
    (length,) = struct.unpack_from("<I", blob, start)
    header_start = start + 4
    if not 0 < length <= 8 << 20 or header_start + length > len(blob):
        raise BundleError("invalid payload header length")
    header = json.loads(blob[header_start:header_start + length])
    if header.get("format") != FORMAT:
        raise BundleError("unsupported payload format")
    position = header_start + length
    check_paths([item["path"] for item in header["files"]])
    entry_imports = []
    for item in header["files"]:
        body = blob[position:position + item["size"]]
        if len(body) != item["size"] or hashlib.sha256(body).hexdigest() != item["sha256"]:
            raise BundleError(f"payload file changed: {item['path']}")
        if item["path"] == "sidecar/main.js":
            entry_imports = _entry_imports(body)
        position += item["size"]
    header["entry_imports"] = entry_imports
    header["start"] = offset
    header["end"] = position
    return header


def inspect(artifact: Path) -> dict:
    return inspect_bytes(artifact.read_bytes())


def inspect_bytes(blob: bytes) -> dict:
    found = []
    index = blob.find(MAGIC)
    while index != -1:
        try:
            found.append(parse(blob, index))
        except (BundleError, ValueError, KeyError, TypeError, AttributeError, struct.error):
            pass
        index = blob.find(MAGIC, index + 1)
    if len(found) != 1:
        raise BundleError(f"expected exactly one embedded payload, found {len(found)}")
    header = found[0]
    paths = {item["path"] for item in header["files"]}
    platform = header["platform"]
    suffix = ".exe" if platform.startswith("win32") else ""
    required = {f"sidecar/bare{suffix}", "sidecar/main.js", "sidecar/package.json", "SKILL.md", "BUILD.json",
                "licenses/LICENSE", "licenses/randomx/LICENSE", "licenses/THIRD_PARTY.json"}
    missing = sorted((required | set(header["entry_imports"])) - paths)
    if missing:
        raise BundleError(f"the payload lacks {', '.join(missing)}")
    other = [path for path in paths if "/prebuilds/" in path and f"/prebuilds/{platform}/" not in path]
    if other:
        raise BundleError(f"the payload carries another platform's addon: {other[0]}")
    return {"platform": platform, "version": header["version"], "files": len(header["files"]),
            "payload_bytes": header["end"] - header["start"], "size": len(blob)}


def check_size(size: int) -> None:
    if size >= SIZE_LIMIT:
        raise BundleError(f"{size} bytes is not below the 200 MiB limit ({SIZE_LIMIT})")


def release_manifest(manifest: dict, digests: dict[str, str], source_sha256: str | None = None) -> dict:
    """Fill each declared asset's digest. Every declared platform must have a built artifact."""
    released = json.loads(json.dumps(manifest))
    assets = released["runtime"]["assets"]
    for platform, asset in assets.items():
        name = asset["file"]
        if name not in digests:
            raise BundleError(f"no artifact for {platform} ({name})")
        if "sha256" in asset and asset["sha256"] != digests[name]:
            raise BundleError(f"the declared digest for {name} does not match")
        asset["sha256"] = digests[name]
    if source_sha256 is not None:
        released["source"]["sha256"] = source_sha256
    return released


REPLACED_NETWORKS = ROOT / "packaging" / "replaced-networks.json"
REPLACED_FIELDS = ["version", "network", "tag", "source_revision", "genesis", "bundle_bytes",
                   "bundle_sha256", "inventory_bytes", "inventory_sha256", "replaced"]


def check_replaced_networks(manifest: dict, path: Path = REPLACED_NETWORKS) -> dict:
    """The tracked record the executable embeds (spec 13 §3.1). A record that maps
    an earlier network must name the release tag that carries its pair."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise BundleError(f"the replaced-network record is unreadable: {error}") from error
    if not isinstance(record, dict) or sorted(record) != sorted(REPLACED_FIELDS):
        raise BundleError("the replaced-network record has missing or unknown fields")
    if record["version"] != 1 or record["network"] != 1 or not isinstance(record["replaced"], list):
        raise BundleError("the replaced-network record is not version 1 for network 1")
    if record["replaced"] and record["tag"] != manifest["source"]["tag"]:
        raise BundleError(f"the replaced-network record names {record['tag']}, "
                          f"the manifest {manifest['source']['tag']}")
    return record


def build(target: str, out_dir: Path, *, cargo: str = "cargo", jobs: str | None = None,
          link_args: list[str] | None = None, node_modules: Path | None = None,
          source: str | None = None, defer_size_check: bool = False) -> dict:
    platform, suffix = TARGETS[target]
    out_dir.mkdir(parents=True, exist_ok=True)
    blob = payload(target, node_modules=node_modules, source=source)
    payload_path = (out_dir / f"payload-{platform}.bin").resolve()
    payload_path.write_bytes(blob)
    target_dir = (out_dir / "cargo").resolve()
    env = dict(os.environ)
    env["NACRE_BUNDLE_PAYLOAD"] = str(payload_path)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    # Reproducible paths: the checkout and Cargo home never enter the binary.
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        [f"--remap-path-prefix={ROOT}=/nacre", f"--remap-path-prefix={cargo_home}=/cargo"]
    )
    argv = [cargo, "rustc", "--locked", "--release", "-p", "nacre", "--bin", "nacre", "--target", target]
    if jobs:
        argv += ["-j", jobs]
    argv += ["--", "--cfg", "nacre_bundle"]
    # Deterministic images: ld64 hashes debug stabs that name rustc's random temporary objects into
    # LC_UUID before the release strip removes them, and link.exe stamps the PE header with the time.
    if target.endswith("-apple-darwin"):
        link_args = ["-Wl,-S", *(link_args or [])]
    elif target.endswith("-windows-msvc"):
        link_args = ["/Brepro", *(link_args or [])]
    for arg in link_args or []:
        argv += ["-C", f"link-arg={arg}"]
    subprocess.run(argv, cwd=ROOT, env=env, check=True)
    built = target_dir / target / "release" / f"nacre{suffix}"
    artifact = out_dir / asset_name(target)
    shutil.copyfile(built, artifact)
    shutil.copymode(built, artifact)
    size = artifact.stat().st_size
    if not defer_size_check:
        check_size(size)
    summary = inspect(artifact)
    record = {
        "target": target,
        "platform": platform,
        "file": artifact.name,
        "size": size,
        "sha256": _sha256_file(artifact),
        "payload_sha256": hashlib.sha256(blob).hexdigest(),
        "payload_files": summary["files"],
        "revision": json.loads(receipt(target, source=source))["revision"],
    }
    (out_dir / f"{artifact.name}.json").write_text(json.dumps(record, indent=1, sort_keys=True) + "\n")
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("payload")
    p.add_argument("--target", required=True, choices=sorted(TARGETS))
    p.add_argument("--out", required=True, type=Path)
    b = commands.add_parser("build")
    b.add_argument("--target", required=True, choices=sorted(TARGETS))
    b.add_argument("--out-dir", type=Path, default=ROOT / "target" / "agenthub")
    b.add_argument("--cargo", default="cargo")
    b.add_argument("--jobs")
    b.add_argument("--link-arg", action="append", default=[])
    b.add_argument("--node-modules", type=Path)
    b.add_argument("--source-revision")
    b.add_argument("--defer-size-check", action="store_true", help="check the release size in the gate")
    i = commands.add_parser("inspect")
    i.add_argument("--artifact", required=True, type=Path)
    s = commands.add_parser("check-size")
    s.add_argument("file", type=Path)
    r = commands.add_parser("release-manifest")
    r.add_argument("--artifacts", required=True, type=Path)
    r.add_argument("--out", required=True, type=Path)
    r.add_argument("--manifest", type=Path, default=ROOT / "agenthub.json")
    r.add_argument("--source-sha256")
    args = parser.parse_args(argv)
    try:
        if args.command == "payload":
            blob = payload(args.target)
            args.out.write_bytes(blob)
            print(json.dumps({"payload": str(args.out), "bytes": len(blob),
                              "sha256": hashlib.sha256(blob).hexdigest()}))
        elif args.command == "build":
            print(json.dumps(build(args.target, args.out_dir, cargo=args.cargo, jobs=args.jobs,
                                   link_args=args.link_arg, node_modules=args.node_modules,
                                   source=args.source_revision, defer_size_check=args.defer_size_check),
                             sort_keys=True))
        elif args.command == "inspect":
            summary = inspect(args.artifact)
            check_size(summary["size"])
            print(json.dumps(summary, sort_keys=True))
        elif args.command == "check-size":
            size = args.file.stat().st_size
            check_size(size)
            print(json.dumps({"file": str(args.file), "size": size, "limit": SIZE_LIMIT}))
        elif args.command == "release-manifest":
            digests = {path.name: _sha256_file(path) for path in args.artifacts.iterdir()
                       if path.is_file() and path.name.startswith("nacre-") and not path.name.endswith(".json")}
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            check_replaced_networks(manifest)
            released = release_manifest(manifest, digests, args.source_sha256)
            if args.out.exists():
                raise BundleError(f"{args.out} already exists")
            args.out.write_text(json.dumps(released, indent=2) + "\n", encoding="utf-8")
            print(json.dumps({"manifest": str(args.out), "assets": len(digests)}))
    except BundleError as error:
        print(f"bundle: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
