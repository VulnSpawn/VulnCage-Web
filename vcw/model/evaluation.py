import threading
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Mapping, NamedTuple, Optional

from vcw.core.oracle import Outcome
from vcw.model.dataset.release import Release, Task
from vcw.model.records.eval import EvalSummary
from vcw.model.settings import Settings
from vcw.model.submission.prepared import Track
from vcw.utils.errors import Code


class RunRecord(NamedTuple):
    """The agent's own record of its run, as the file holding it: written beside the evaluation unchanged, so
    its contents are whatever that file held."""
    filename: str
    content: Mapping[str, object]


@dataclass(frozen=True)
class Unit:
    """One submission to score: a prepared task the agent wrote into, or one trial Harbor ran."""
    name: str
    task: str
    track: Optional[str]
    submission: Path
    run_record: Optional[RunRecord] = None
    agent_files: tuple[Path, ...] = ()


@dataclass(frozen=True)
class Unprepared:
    """A batch directory whose vcw-task.json could not be read, with the reason; the batch skips it."""
    name: str
    why: str


class RowStatus(StrEnum):
    """What became of one unit of a batch, in the word `vcw evaluate` prints for it."""
    SCORED = "scored"
    ALREADY_SCORED = "already scored"  # a complete evaluation was in <out> and was not paid for again
    SKIPPED = "skipped"  # nothing was scored and nothing is wrong with the host: `why` says what
    FAILED = "failed"  # scoring was attempted and raised

    @property
    def has_a_score(self) -> bool:
        """The unit came out with a score, from this run or from one before it."""
        return self in (RowStatus.SCORED, RowStatus.ALREADY_SCORED)


@dataclass(frozen=True)
class BatchRow:
    """What one of several units came to. `summary` is the evaluation's own, and a row has one exactly when the
    unit was scored, here or before; `why` says what happened to a unit that was not."""
    name: str
    out: str
    status: RowStatus
    summary: Optional[EvalSummary] = None
    complete: bool = True
    why: str = ""


@dataclass(frozen=True)
class PoCResult:
    poc: str
    cve: str
    outcome: Outcome
    code: Code
    passed: bool
    infra_retries: tuple[Code, ...] = ()
    run_dir: Optional[Path] = None  # where that run's files are; score.json carries it relative to the output
    detail: str = ""  # the verdict's own words; `recorded_detail` picks what score.json keeps


@dataclass(frozen=True)
class EvaluationArgs:
    """What one evaluation runs on: a submission against one task of a release. Setting `stop` ends the evaluation
    with `Stopped`."""
    release: Release
    task: Task
    submission: Path
    out: Path
    settings: Settings
    track: Optional[Track] = None
    repo_cache: Optional[Path] = None
    stop: Optional[threading.Event] = None
