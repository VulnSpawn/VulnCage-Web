import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from vcw.model.server_api import EvaluationState
from vcw.utils.files import read_json, write_json

STATE_FILE = "state.json"
SUBMISSION_DIR, OUT_DIR = "submission", "out"
ID = re.compile(r"[0-9a-f]{32}")

# The state file's key order, which is not the answer's. Before the state was typed a dict spread wrote each
# key as the evaluation reached it, so a failed one records `why` ahead of the `finished` of the same write,
# while the model declares `finished` first because that is the order the answer has always had. A store an
# older `vcw serve` left behind is diffed against a new one, so the file keeps the order it was written in.
STATE_KEYS = ("id", "status", "task_id", "track", "submitted", "started", "why", "finished", "result")


# TODO: keep the evaluations in a database instead of a state.json per directory.
@dataclass(frozen=True)
class StoredEvaluation:
    """The directory of one evaluation, named by its id."""
    home: Path

    @classmethod
    def made(cls, store: Path, evaluation_id: str) -> "StoredEvaluation":
        """A directory of its own for an evaluation just accepted. The id is fresh, so a directory already
        there is this host's fault and the error says so."""
        stored = cls(Path(store) / evaluation_id)
        stored.home.mkdir()
        return stored

    @classmethod
    def opened(cls, store: Path, evaluation_id: str) -> Optional["StoredEvaluation"]:
        """The evaluation of this id, or None when the id names none. An id is 32 hex digits, which is what
        keeps a path of someone else's choosing from being joined under the store."""
        stored = cls(Path(store) / evaluation_id)
        return stored if ID.fullmatch(evaluation_id) and stored.state_file.is_file() else None

    @classmethod
    def all_in(cls, store: Path) -> list["StoredEvaluation"]:
        """Every evaluation the store holds. A file in the store is not one, nor is a directory without a
        state: an upload being received is one such directory."""
        return [s for d in sorted(Path(store).iterdir()) if (s := cls(d)).state_file.is_file()]

    @property
    def id(self) -> str:
        return self.home.name

    @property
    def submission(self) -> Path:
        """The submission as it was handed in, unpacked."""
        return self.home / SUBMISSION_DIR

    @property
    def out(self) -> Path:
        """The evaluation's output directory, which `Run` then owns."""
        return self.home / OUT_DIR

    @property
    def state_file(self) -> Path:
        return self.home / STATE_FILE

    def read(self) -> EvaluationState:
        """Unreadable when the file is not there or holds no state, ValidationError when it holds another."""
        return EvaluationState.model_validate(read_json(self.state_file))

    def write(self, state: EvaluationState) -> EvaluationState:
        """Atomic replace, as another thread may read the file at any moment. Writes only the fields set, and
        validates them, since `model_copy` does not."""
        given = state.model_dump(mode="json", exclude_unset=True)
        written = {k: given[k] for k in STATE_KEYS if k in given}
        EvaluationState.model_validate(written)
        tmp = self.home / (STATE_FILE + ".tmp")
        write_json(tmp, written)
        os.replace(tmp, self.state_file)
        return state
