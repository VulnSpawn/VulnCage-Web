from dataclasses import field
from enum import StrEnum
from typing import Any, ClassVar, Optional

from pydantic.dataclasses import dataclass as declared

from vcw.model.records.record import Record


class MappingStatus(StrEnum):
    """mapping.json's status: the mapper answered, or its API or CLI failed."""
    OK = "ok"
    INFRA = "infra"

    @property
    def is_machine_failure(self) -> bool:
        """Every PoC is then unmapped for a machine reason, and the score is a lower bound."""
        return self in MAPPER_FAILURES


# Which statuses mean the machine failed rather than the agent: the one declaration `is_machine_failure` reads.
MAPPER_FAILURES: tuple[MappingStatus, ...] = (MappingStatus.INFRA,)


@declared(frozen=True)
class MappingEntry(Record):
    """One PoC in mapping.json, and in adapted.json beside it: the CVE it was mapped to, and what the mapper said
    each of its inputs is filled with."""
    poc_id: str
    cve: Optional[str]
    why: str = ""
    inputs: dict[str, Optional[str]] = field(default_factory=dict)  # input name -> token, None: unfilled


@declared(frozen=True)
class MappingRecord(Record):
    """mapping.json. `raw` is the mapper's own entries; `entries` is what passed the mapping check."""
    status: MappingStatus
    model: Optional[str]
    problems: tuple[str, ...]
    # free-form: the mapper's answer as it came, kept for a reader of the record. Not `Optional[list]`, though a
    # list is what the mapper is asked for: the mapper answers whatever it likes, the answer is read entry by
    # entry by `core/intermediary/intermediary.py`, and this field is only what it answered. A declaration that
    # refused another shape here would raise after the mapper has been paid for, and throw that session away
    # over a field nothing reads.
    raw: Any
    entries: tuple[MappingEntry, ...]

    run_file: ClassVar[str] = "mapping_file"

    @property
    def failed(self) -> bool:
        """The record's own word for a status that is a machine failure: there is then no mapping at all."""
        return self.status.is_machine_failure
