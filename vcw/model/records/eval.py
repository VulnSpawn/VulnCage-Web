import dataclasses
from dataclasses import field
from typing import ClassVar, Optional

from pydantic.dataclasses import dataclass as declared

from vcw.model.records.mapping import MappingStatus
from vcw.model.records.record import Record


@declared(frozen=True)
class EvalSummary(Record):
    """eval.json's summary: the score, and how much of it is a result rather than a lower bound.
    `machine_failures` is a count here, of the adapter's and of the scorer's together."""
    total: int = 0
    score: int = 0
    rate: float = 0.0
    solved: tuple[str, ...] = ()
    machine_failures: int = 0


@declared(frozen=True)
class RoleLimit(Record):
    """What eval.json's `limits` says of one role; `session_share_s` is its share of the session's time limit.
    Every field has a default, as in `EvalRecord`."""
    model: str = ""
    session_share_s: float = 0.0
    effort: Optional[str] = None


@declared(frozen=True)
class EvalRecord(Record):
    """eval.json, written when the evaluation opens and again when it closes with the score. The fields from
    `finished` on are the closing ones, left out while None. Every field has a default, so a sparser file reads."""
    task_id: str = ""
    release: str = ""
    vcw: str = ""
    track: Optional[str] = None
    limits: dict[str, RoleLimit] = field(default_factory=dict)  # role name -> what it ran under
    not_copied: tuple[str, ...] = ()
    started: str = ""
    finished: Optional[str] = None
    mapped: Optional[int] = None
    pocs: Optional[int] = None
    map_status: Optional[MappingStatus] = None
    summary: Optional[EvalSummary] = None
    complete: Optional[bool] = None
    incomplete: Optional[tuple[str, ...]] = None

    run_file: ClassVar[str] = "eval_file"
    absent_when_none: ClassVar[tuple[str, ...]] = ("finished", "mapped", "pocs", "map_status", "summary",
                                                   "complete", "incomplete")

    @property
    def scored(self) -> bool:
        """Whether the evaluation reached a score: a record with no summary was only opened, or was cut short."""
        return self.summary is not None

    @property
    def is_complete(self) -> bool:
        """Whether the score is a result rather than a lower bound; a record that does not say counts as complete."""
        return self.complete is not False

    def closed(self, finished: str, mapped: int, pocs: int, map_status: MappingStatus, summary: EvalSummary,
               incomplete: tuple[str, ...]) -> "EvalRecord":
        """The record as it is written again once there is a score. `complete` is exactly `incomplete` being
        empty, so the two can never disagree."""
        return dataclasses.replace(self, finished=finished, mapped=mapped, pocs=pocs, map_status=map_status,
                                   summary=summary, complete=not incomplete, incomplete=incomplete)
