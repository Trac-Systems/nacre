"""Reserved entry point for the independent cross-check."""

from typing import NoReturn

from ..outcome import FamilyNotImplemented
from .api import Job


def compare(job: Job) -> NoReturn:
    raise FamilyNotImplemented(job.key)
