from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, ConfigDict
from pydantic.dataclasses import dataclass as declared

from vcw.model.dataset.release import Release
from vcw.model.records.eval import EvalRecord
from vcw.model.settings import Settings

TOKEN_ENV = "VCW_SERVER_TOKEN"


class Status(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    LOST = "lost"


UNFINISHED = (Status.QUEUED, Status.RUNNING)


class Accepted(BaseModel):
    id: str


class Summary(BaseModel):
    """The score, as a sender is told it. eval.json's own summary (records.EvalSummary) has the same shape; the
    two are declared apart because this one is the wire and may not follow the record."""
    total: int
    score: int
    rate: float
    solved: list[str]
    machine_failures: int


class EvaluationResult(BaseModel):
    """Of eval.json: the score and what it is of, nothing about how a CVE is judged."""
    model_config = ConfigDict(extra="ignore")

    task_id: str
    release: str
    vcw: str
    track: Optional[str]
    pocs: int
    mapped: int
    summary: Summary
    complete: bool
    incomplete: list[str]
    started: str
    finished: str

    @classmethod
    def of(cls, rec: EvalRecord) -> "EvaluationResult":
        """What the sender is told of an evaluation that finished: `vcw serve` answers it for no other."""
        return cls.model_validate(rec.to_json())


class EvaluationState(BaseModel):
    """Where one evaluation stands, which is what a status request is answered with and what the server keeps in
    its store. Not `core.evaluation.evaluation.Evaluation`, which is the evaluation itself and runs."""
    id: str
    status: Status
    task_id: str
    track: Optional[str]
    submitted: str
    started: Optional[str] = None
    finished: Optional[str] = None
    why: Optional[str] = None
    result: Optional[EvaluationResult] = None


@declared(frozen=True)
class Ended:
    """How one evaluation ended: the status it reached, and why where its sender can act on that.
    A None `why` leaves the key out of the record."""
    status: Status
    why: Optional[str] = None

    def applied_to(self, state: EvaluationState, finished: str) -> EvaluationState:
        """`state`, ended, with the time it ended at. Only the fields an end sets are touched, so everything the
        evaluation was accepted with is kept and a key it never reached stays absent."""
        return state.model_copy(update={"status": self.status, "finished": finished,
                                        **({"why": self.why} if self.why is not None else {})})


@dataclass(frozen=True)
class Service:
    """What one `vcw serve` was started with."""
    release: Release
    store: Path
    cfg: Settings
    token: str
    jobs: int = 1
    full_output: bool = False
