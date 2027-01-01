import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from vcw.model.answers import AdaptedPoC
from vcw.model.dataset.task_cve import TaskCVE
from vcw.model.records.adapted import Adaptation
from vcw.model.records.mapping import MappingEntry
from vcw.model.records.output_dir import Run
from vcw.model.settings import Settings
from vcw.model.submission.submission import Problem, Submission
from vcw.utils.git import Mirror

# the adapter's try tool, as the session names it and as its server is started
SERVER = "vcw"
TOOL = "run_on_vulnerable"
TOOL_NAME = f"mcp__{SERVER}__{TOOL}"
CONCURRENCY_ENV = "VCW_TRY_CONCURRENCY"


@dataclass(frozen=True)
class WorkflowArgs:
    """What the workflow is started with (plugin/workflows/intermediary.js reads these keys)."""
    nonce: str  # the workflow returns it, so a result is known to be this run's
    pocs: tuple[str, ...]
    cves: tuple[str, ...]
    map_dir: Path
    poc_briefs: dict[str, Path]
    cve_briefs: dict[str, Path]
    effort: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Judged:
    """What one answer says and what its tries showed: the record as far as the answer itself takes it, and the
    adapted PoC that would be scored."""
    record: Adaptation
    adapted_poc: AdaptedPoC


@dataclass(frozen=True)
class CheckedMapping:
    """What one mapper's answer left: the entries the evaluation runs under, and what was wrong with the answer."""
    entries: tuple[MappingEntry, ...]
    problems: tuple[Problem, ...]


@dataclass(frozen=True)
class Materials:
    """What one evaluation's agents work from. `api_doc` is None for a task that lists no interfaces."""
    submission: Submission
    ground_truth: dict[str, TaskCVE]
    source_tree: Path
    repository: Mirror
    api_doc: Optional[str]


@dataclass(frozen=True)
class IntermediaryArgs:
    """What the intermediary of one run works with."""
    run: Run
    settings: Settings
    task_dir: Path
    use_table: Path
    stop: threading.Event


@dataclass(frozen=True)
class MappingCheckArgs:
    """What a mapper's answer is checked against: the submission and the task's ground truth."""
    submission: Submission
    ground_truth: dict[str, TaskCVE]


@dataclass(frozen=True)
class AdaptationCheckArgs:
    """What the adapters' answers of one run are checked against: the submission, ground truth and interface list."""
    run: Run
    submission: Submission
    ground_truth: dict[str, TaskCVE]
    api_doc: Optional[str]
