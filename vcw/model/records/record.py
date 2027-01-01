from collections.abc import Mapping
from functools import cache
from typing import Any, ClassVar

from pydantic import SerializerFunctionWrapHandler, TypeAdapter, model_serializer


class Record:
    """Base of a record kept in a file, declared `@declared(frozen=True)`; fields are written in declaration order.
    `absent_when_none` fields are left out while None; override `written_keys` to leave out more. A record that is
    a file of its own names in `run_file` the `Run` property holding that file."""

    run_file: ClassVar[str]
    absent_when_none: ClassVar[tuple[str, ...]] = ()

    def written_keys(self, declared: Mapping[str, Any]) -> tuple[str, ...]:
        """Which of the record's `declared` fields this instance writes, in the order the file has them. The
        default is every one of them, less the `absent_when_none` fields this instance does not carry."""
        return tuple(k for k, v in declared.items() if v is not None or k not in self.absent_when_none)

    @model_serializer(mode="wrap")
    def _file_shape(self, fields: SerializerFunctionWrapHandler) -> dict[str, Any]:
        return written_fields(self, fields)

    def to_json(self) -> dict[str, Any]:
        """The record as its file holds it."""
        return _writer(type(self)).dump_python(self, mode="json")


def written_fields(record: Record, fields: SerializerFunctionWrapHandler) -> dict[str, Any]:
    """The fields this record writes: what its declaration gives, cut down and ordered by `written_keys`."""
    declared = fields(record)
    return {k: declared[k] for k in record.written_keys(declared)}


@cache
def _writer(record_type: type) -> TypeAdapter:
    """The adapter that writes `record_type`. Built once per type: building one walks the whole declaration."""
    return TypeAdapter(record_type)
