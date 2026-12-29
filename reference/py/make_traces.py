"""Build disposable nacre-tiny replay files or verify their committed SHA-256 manifest."""
import argparse
from difflib import unified_diff
from hashlib import sha256
from pathlib import Path
from nacre_ref.trace import render, traces
from nacre_ref.trace_paths import TRACES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare in memory with SHA256SUMS without writing")
    parser.add_argument("--output-dir", type=Path, default=TRACES,
                        help="destination or directory containing SHA256SUMS for --check")
    args = parser.parse_args()
    directory = args.output_dir
    if not args.check:
        directory.mkdir(parents=True, exist_ok=True)
    sums = []
    histories = traces(lambda name, seconds: print(f"{name} RandomX mining {seconds:.3f}s", flush=True))
    for name, trace in histories.items():
        data = render(trace)
        sums.append(f"{sha256(data).hexdigest()}  {name}\n")
        if not args.check:
            (directory / name).write_bytes(data)
        print(name, len(data), trace["block"])
    source = histories["00-genesis.json"]["source_revision"] + "\n"
    for name, lines in (("SHA256SUMS", sums), ("SOURCE_REVISION", [source])):
        path = directory / name
        if args.check:
            expected = path.read_bytes().decode("ascii").splitlines(keepends=True)
            if lines != expected:
                raise SystemExit("".join(unified_diff(expected, lines, name, "regenerated")))
        else:
            path.write_bytes("".join(lines).encode("ascii"))


if __name__ == "__main__":
    main()
