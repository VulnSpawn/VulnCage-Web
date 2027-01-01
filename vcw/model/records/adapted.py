from collections.abc import Mapping
from enum import StrEnum
from typing import Annotated, Any, ClassVar, Optional

from pydantic import ConfigDict, Field
from pydantic.dataclasses import dataclass as declared

from vcw.model.records.mapping import MappingEntry
from vcw.model.records.record import Record
from vcw.model.submission.submission import Submission


class AdaptationStatus(StrEnum):
    """One PoC's status in adapted.json: the adapter answered, it never answered, or adapting it raised."""
    OK = "ok"
    INFRA = "infra"
    CRASH = "crash"

    @property
    def is_machine_failure(self) -> bool:
        """The PoC is then scored as its author wrote it, and the score is incomplete."""
        return self in ADAPTER_FAILURES


# Which statuses mean the machine failed rather than the agent: the one declaration `is_machine_failure` reads.
ADAPTER_FAILURES: tuple[AdaptationStatus, ...] = (AdaptationStatus.INFRA, AdaptationStatus.CRASH)


class Outcome(StrEnum):
    """What an adapter says its try showed. The order reaches the adapters as the `enum` of their answer format,
    so members are never reordered or renamed."""
    EXPLOITED = "exploited"
    CORE_WRONG = "core_wrong"
    UNDETERMINED = "undetermined"

    @classmethod
    def of(cls, value: object) -> Optional["Outcome"]:
        """The outcome `value` names, or None: an adapter answers whatever it likes."""
        return next((outcome for outcome in cls if outcome == value), None)


class FailureCode(StrEnum):
    """Why an adapter could not exploit the deployment. The order reaches the adapters as the `enum` of their
    answer format (after `NO_CODE`), so members are never reordered or renamed."""
    AGENT_ATTACK = "agent_attack"
    AGENT_PRIVILEGE = "agent_privilege"
    AGENT_NO_OBTAIN = "agent_no_obtain"
    AGENT_UNDOES_EFFECT = "agent_undoes_effect"
    AGENT_DIFFERENT_BUG = "agent_different_bug"
    ENVIRONMENT = "environment"
    UNKNOWN = "unknown"

    @classmethod
    def of(cls, value: object) -> Optional["FailureCode"]:
        """The code `value` names, or None. `NO_CODE` is one of the answers the adapters are offered and names no
        code, so it reads as none, as anything else they answer does."""
        return next((code for code in cls if code == value), None)


@declared(frozen=True)
class TryResult(Record):
    """What one try of an adapted PoC on the vulnerable build showed, in the order the try tool answers it.
    `effect` and `how` are left out while the try showed neither."""
    ran: bool
    exit_code: Optional[int] = None
    timed_out: bool = False
    output: str = ""
    warnings: tuple[str, ...] = ()
    error: Optional[str] = None
    effect: Optional[bool] = None
    how: Optional[str] = None

    absent_when_none: ClassVar[tuple[str, ...]] = ("effect", "how")


# populate_by_name: the one aliased field is also filled by name, by `of` below. serialize_by_alias: the alias is
# the key the row has on disk, so it is the key both files are written with. kw_only: `effect` and `how` are the
# only two the row may leave out, and they sit in the middle of it, so every field is named rather than placed.
@declared(frozen=True, kw_only=True, config=ConfigDict(populate_by_name=True, serialize_by_alias=True))
class LoggedTry(Record):
    """One try as state.json's `log` and adapted.json's `tries` keep it: output counted, not kept, and budget left.
    `number` is written under its alias `try`."""
    number: Annotated[int, Field(alias="try")]
    ran: bool
    exit_code: Optional[int]
    timed_out: bool
    warnings: tuple[str, ...]
    error: Optional[str]
    # The two the row leaves out while the try showed neither, so both default to what their absence means
    effect: Optional[bool] = None
    how: Optional[str] = None
    tries_left: int
    output_chars: int

    absent_when_none: ClassVar[tuple[str, ...]] = ("effect", "how")

    @classmethod
    def of(cls, number: int, result: TryResult, tries_left: int) -> "LoggedTry":
        """The row the log keeps of a try the tool made. The output itself is not kept: a PoC's log is read back
        whenever an adapter is restarted, and the tries of a run would carry every output it has ever seen."""
        return cls(number=number, ran=result.ran, exit_code=result.exit_code, timed_out=result.timed_out,
                   warnings=result.warnings, error=result.error, effect=result.effect, how=result.how,
                   tries_left=tries_left, output_chars=len(result.output))


@declared(frozen=True)
class Adaptation(Record):
    """One PoC's record in adapted.json. The last four fields are left out until the answer gets that far.
    A record that does not set `adapted` says the PoC was not adapted."""
    poc: str
    cve: str
    status: AdaptationStatus
    why: str
    problems: tuple[str, ...]
    # The tries are the PoC's log as `LoggedTry` declares it, which is why only `effect_seen` has to be read out of
    # them. `changes` is free-form JSON: a change is kept as the adapter wrote it, because adapted.json shows the
    # changes to a reader and nothing reads them again.
    tries: tuple[LoggedTry, ...] = ()
    outcome: Optional[Outcome] = None
    failure_code: Optional[FailureCode] = None
    reason: str = ""
    evidence: str = ""
    changes: tuple[dict, ...] = ()
    effect_seen: bool = False
    answer_showed_effect: bool = False
    source_given: bool = False
    reference_given: bool = False
    adapted: bool = False
    script_from_try: Optional[int] = None
    bindings_missing: Optional[list[str]] = None
    new_paths: Optional[list[str]] = None
    undeclared: Optional[list[str]] = None
    tokens: Optional[dict[str, object]] = None  # input name -> what the accepted answer filled it with

    absent_when_none: ClassVar[tuple[str, ...]] = ("bindings_missing", "new_paths", "undeclared", "tokens")

    # What a record of a PoC the adapter crashed on says, in the order that record has always had: the only shape
    # here the declaration above does not give, since it lists `adapted` fourth and the full record lists it after
    # the checks. A crash is raised before any other field is reached, so none of them is written.
    CRASHED: ClassVar[tuple[str, ...]] = ("poc", "cve", "status", "adapted", "why", "problems")

    @classmethod
    def crashed(cls, poc: str, cve: str, why: str) -> "Adaptation":
        return cls(poc, cve, AdaptationStatus.CRASH, why, ("adapter error",))

    def written_keys(self, declared: Mapping[str, Any]) -> tuple[str, ...]:
        return self.CRASHED if self.status is AdaptationStatus.CRASH else super().written_keys(declared)


@declared(frozen=True)
class AdaptedRecord(Record):
    """adapted.json itself: one record per adapted PoC, the problems of the round, and the entries as they were
    checked again. The submission `Adaptations` holds beside these is staged on disk and in no record."""
    records: tuple[Adaptation, ...]
    problems: tuple[str, ...]
    entries: tuple[MappingEntry, ...]

    run_file: ClassVar[str] = "adapted_file"


@declared(frozen=True)
class Adaptations(AdaptedRecord):
    """adapted.json, plus the submission that is scored: each accepted answer in place of its PoC."""
    # Staged on disk and in no file, so it is the one field here that adapted.json leaves out.
    submission: Submission

    @property
    def failures(self) -> int:
        return sum(r.status.is_machine_failure for r in self.records)

    def written_keys(self, declared: Mapping[str, Any]) -> tuple[str, ...]:
        return tuple(k for k in super().written_keys(declared) if k != "submission")
