from collections.abc import Mapping
from typing import Any, ClassVar, Optional

from pydantic.dataclasses import dataclass as declared

from vcw.model.records.record import Record


@declared(frozen=True)
class ScoreRow(Record):
    """One PoC's run in score.json. `run_dir` is relative to the output directory, null if the run left none.
    `detail` is the verdict's redacted words, empty for codes raised before any deployment. `outcome` and `code` are
    plain strings, so names from another release still read."""
    poc: str
    cve: str
    outcome: str
    code: str
    passed: bool
    infra_retries: tuple[str, ...] = ()
    run_dir: Optional[str] = None
    detail: Optional[str] = None

    # A row of a run scored before these two existed carries neither, and reads and writes as the six keys it has.
    # `detail` is what that is asked of, because the scorer records one for every run, while `run_dir` is null for
    # a run that left no directory: `absent_when_none` would drop that row's `run_dir` and write seven keys where
    # the file has eight.
    PAIRED: ClassVar[tuple[str, ...]] = ("run_dir", "detail")

    def written_keys(self, declared: Mapping[str, Any]) -> tuple[str, ...]:
        keys = super().written_keys(declared)
        return keys if self.detail is not None else tuple(k for k in keys if k not in self.PAIRED)


@declared(frozen=True)
class MachineFailure(Record):
    """One run of score.json's `machine_failures`: never credited, and what makes a score a lower bound."""
    poc: str
    cve: str
    code: str


@declared(frozen=True, kw_only=True)
class ScoreReport(Record):
    """score.json: which of the task's CVEs the submission solved, and every run behind that. Only `solved`, `score`
    and `total` are required. `machine_failures` lists the runs that said nothing about their PoC."""
    gt: tuple[str, ...] = ()
    solved: tuple[str, ...]
    score: int
    total: int
    rate: float = 0.0
    pocs: int = 0
    mapped: int = 0
    unmapped: tuple[str, ...] = ()
    runs: tuple[ScoreRow, ...] = ()
    submission_problems: tuple[str, ...] = ()
    machine_failures: tuple[MachineFailure, ...] = ()

    run_file: ClassVar[str] = "score_file"
