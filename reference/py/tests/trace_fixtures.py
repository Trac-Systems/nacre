"""Prepared trace inputs for the reference suite."""
import json
from functools import cache

from reference.py.nacre_ref.trace_paths import trace_dir


@cache
def archived_trace(name, source_revision=None):
    return json.loads((trace_dir(source_revision) / name).read_bytes())
