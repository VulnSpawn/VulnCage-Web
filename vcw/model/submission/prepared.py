from enum import StrEnum
from typing import Optional

from pydantic import BaseModel, ConfigDict, field_validator

from vcw.utils.errors import InputError

PREPARED_FILE = "vcw-task.json"  # which task and track a prepared directory is for


class Track(StrEnum):
    """What the agent was given. base: the prompt only; nvd: also the CVEs' public descriptions."""
    BASE = "base"
    NVD = "nvd"

    @classmethod
    def names(cls) -> tuple[str, ...]:
        """The values as a complaint has always listed them, here and in the server's 400."""
        return tuple(t.value for t in cls)

    @classmethod
    def of(cls, value: str) -> "Track":
        try:
            return cls(value)
        except ValueError:
            raise InputError(f"track must be one of {cls.names()}") from None


class PreparedTask(BaseModel):
    """vcw-task.json, in written order. A field left out, null or written as a number reads as its default; one
    holding structure makes the directory unreadable. `track` stays plain text until `vcw evaluate` checks it."""
    model_config = ConfigDict(frozen=True)

    task_id: str = ""
    task: str = ""
    track: Optional[str] = None
    submission: str = ""

    @field_validator("task_id", "task", "submission", mode="before")
    @classmethod
    def _plain_text(cls, v: object) -> object:
        """Null, absent, empty and 0 all read as the default: `task` then names no task and `submission` is
        the directory `vcw prepare` would have named."""
        if not v:
            return ""
        return str(v) if isinstance(v, (int, float)) else v

    @field_validator("track", mode="before")
    @classmethod
    def _track_text(cls, v: object) -> object:
        """None stays apart from a name: without a track `vcw report` lists the result as untracked, which is not
        what an empty track means."""
        return str(v) if isinstance(v, (int, float)) else v

    def to_json(self) -> dict[str, object]:
        return self.model_dump(mode="json")
