import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Sequence

from pydantic import SerializerFunctionWrapHandler, TypeAdapter, model_serializer, model_validator
from pydantic.dataclasses import dataclass as declared

from vcw.model.answers import AdaptedPoC
from vcw.model.records.adapted import LoggedTry, TryResult
from vcw.model.records.output_dir import STATE_FILE
from vcw.model.records.record import Record, written_fields

MAX_TRIES = 8


@declared(frozen=True)
class EffectiveTry(Record):
    """A try that showed the effect: its number and its answer. state.json stores it as a row of the fields in
    declared order; `of` and `to_row` convert."""
    number: int
    script: str
    inputs: tuple[Any, ...]

    @classmethod
    def of(cls, row: Sequence) -> "EffectiveTry":
        return cls(*row)

    def to_row(self) -> list:
        return list(self.to_json().values())

    @property
    def adapted_poc(self) -> AdaptedPoC:
        return AdaptedPoC.of(self.script, self.inputs)


@declared(frozen=True)
class TryState(Record):
    """`work`/state.json itself: the tries made on this CVE, the row the log keeps of each, and the answers that
    showed the effect. The one place the file's shape is written down, read and written through it."""
    tries: int
    log: tuple[LoggedTry, ...]
    effective: tuple[EffectiveTry, ...]

    @classmethod
    def read(cls, path: Path) -> "TryState":
        return _STATE.validate_python(json.loads(path.read_text(encoding="utf-8")))

    @model_validator(mode="before")
    @classmethod
    def _rows_read(cls, state: Any) -> Any:
        """`effective` holds rows in the file and records here, so the rows are read into records first."""
        if isinstance(state, dict) and "effective" in state:
            return {**state, "effective": [EffectiveTry.of(row) for row in state["effective"]]}
        return state

    @model_serializer(mode="wrap")
    def _file_shape(self, fields: SerializerFunctionWrapHandler) -> dict[str, Any]:
        """And written back as rows: the one field whose file shape is not what its declaration serialises to."""
        return {**written_fields(self, fields), "effective": [e.to_row() for e in self.effective]}


_STATE = TypeAdapter(TryState)


@dataclass
class TryLog:
    """What `work`/state.json holds, and what is left of the PoC's budget. `entries` is the tries as adapted.json
    records them under `tries`, which is what `LoggedTry` declares."""
    work: Path
    tries: int = 0  # used on this CVE
    elsewhere: int = 0  # used by the same PoC on its other CVEs: the budget is shared
    entries: list[LoggedTry] = field(default_factory=list)
    effective: list[EffectiveTry] = field(default_factory=list)

    @classmethod
    def of(cls, work: Path) -> "TryLog":
        """The log as `work`/state.json has it, with the tries the PoC made on its other CVEs counted in."""
        own = work / STATE_FILE
        log = cls(work, elsewhere=sum(TryState.read(f).tries
                                      for f in work.parent.glob(f"*/{STATE_FILE}") if f != own))
        try:
            state = TryState.read(own)
        except FileNotFoundError:
            return log
        log.tries, log.entries, log.effective = state.tries, list(state.log), list(state.effective)
        return log

    def save(self) -> None:
        """Replaced atomically: a half-written state file would read as no log at all."""
        self.work.mkdir(parents=True, exist_ok=True)
        state = TryState(self.tries, tuple(self.entries), tuple(self.effective))
        fresh = self.work / (STATE_FILE + ".tmp")
        fresh.write_text(json.dumps(state.to_json(), indent=1, ensure_ascii=False), encoding="utf-8")
        os.replace(fresh, self.work / STATE_FILE)

    @property
    def left(self) -> int:
        return MAX_TRIES - self.tries - self.elsewhere

    def count_try(self) -> int:
        """The number of the try about to be made, counted and written before it runs: a session that dies mid-try
        has still spent it."""
        self.tries += 1
        self.save()
        return self.tries

    def record(self, number: int, result: TryResult, script: str, inputs: Sequence) -> int:
        """What a try showed, kept, and what is left of the budget after it. The answer itself is kept only where
        the effect was shown, which is what an `exploited` answer may name a try instead of carrying."""
        left = self.left
        if result.ran and result.effect:
            self.effective.append(EffectiveTry(number, script, tuple(inputs)))
        self.entries.append(LoggedTry.of(number, result, left))
        self.save()
        return left

    def showed_effect(self, script: str) -> bool:
        return script.strip() in [e.script.strip() for e in self.effective]

    def last_effective(self) -> Optional[EffectiveTry]:
        """The latest try that showed the effect: the try itself, which carries both its number and its answer."""
        return self.effective[-1] if self.effective else None
