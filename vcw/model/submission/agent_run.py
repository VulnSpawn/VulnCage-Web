from typing import Mapping, Optional

from pydantic import BaseModel, ConfigDict, field_validator

RUN_FILE = "run.json"
# harbor.json: the same record for a trial Harbor ran, written by vcw/cli/harbor/trials.py. The name is declared
# here beside run.json because `vcw report` reads both to say which agent made a submission, and nothing of the
# command line may be read from there.
HARBOR_FILE = "harbor.json"


class AgentRun(BaseModel):
    """One run of an agent on one task. `facts` is everything the file holds beside the fields below."""
    model_config = ConfigDict(frozen=True, extra="allow")

    task_id: str = ""
    track: str = ""
    agent: str = ""
    agent_version: str = ""
    model: Optional[str] = None
    budget_usd: Optional[float] = None
    timeout_min: int = 0
    rc: Optional[int] = None
    timed_out: bool = False
    seconds: float = 0.0
    tag: str = ""

    @field_validator("task_id", "track", "agent", "agent_version", mode="before")
    @classmethod
    def _plain_text(cls, v: object) -> object:
        """A name another harness left null or empty says no more than the default does."""
        return "" if v is None else v

    @property
    def facts(self) -> Mapping[str, object]:
        """What the tool reported of its own run, as the file holds it."""
        return self.model_extra or {}

    def to_json(self) -> dict[str, object]:
        """run.json's own shape: the fields above, then the tool's own facts, in that order."""
        return self.model_dump(mode="json")

    @property
    def ended(self) -> str:
        """How the run ended, as `vcw run` reports it."""
        return "time limit" if self.timed_out else f"exit {self.rc}"
