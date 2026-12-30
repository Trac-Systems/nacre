"""Locate the official disposable traces by source revision."""
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
TRACES = ROOT / "spec" / "traces"
NODE_TRANSITIONS = ROOT / "reference" / "traces-node" / "transitions"
SECOND_LAYOUT_SOURCE_REVISION = "c92933728c4ae02add00f7c766faaf58bae74fd7ab04cb5a2eef044ebcfc6c5c"
FIRST_LAYOUT_SOURCE_REVISION = "c7075513bac81226c5540477a9eedf60065c18ef60652a50eff4568b4bdcff72"


def definition_document(i):
    """Read the frozen definition used to produce the trace."""
    directory = TRACES.parent
    if i in (5, 6, 10, 12, 13, 15):
        directory = directory / "frozen" / "d24"
    path, = directory.glob(f"{i:02}-*.md")
    return path.read_bytes()


def trace_dir(source_revision=None):
    if source_revision is None:
        return TRACES
    directory = TRACES
    if (directory / "SOURCE_REVISION").read_text().strip() != source_revision:
        raise ValueError(f"unsupported trace source revision {source_revision}")
    return directory
