"""Verify a public founding bundle independently of the Rust implementation.

    python3 -I -B reference/py/check_founding.py verify --bundle DIR --inventory FILE [--genesis HEX] [--revision HEX]

Isolated mode keeps the working directory and the environment off sys.path;
this entry point adds only its own directory so the reference package loads.
The verifier needs the standard library and the reference modules only.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from nacre_ref.founding_check import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
