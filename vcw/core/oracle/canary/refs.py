import re
from typing import TYPE_CHECKING, Mapping, Optional, Union

from vcw.utils.errors import Code, CodedError

if TYPE_CHECKING:
    from vcw.core.oracle.declaration.values import PathValue, Value

_INT = re.compile(r"^-?[0-9]+$")
_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# Paths are passed to docker as argv, but keep them free of shell metacharacters anyway.
_PATH_CHARS = re.compile(r"[A-Za-z0-9_./@+:,=-]+")


class RefError(CodedError, ValueError):
    pass


def resolve(value: "Value", values: Mapping[str, str]) -> Union[int, str]:
    return value if isinstance(value, (str, int)) else value.resolve(values)


def resolve_path(value: "PathValue", values: Mapping[str, str]) -> str:
    resolved = resolve(value, values)
    if not isinstance(resolved, str):
        raise RefError(Code.REF_TYPE, "a path must resolve to a string")
    return check_path(resolved)


def typed(ref: str, type_: str, values: Mapping[str, str]) -> Union[int, str]:
    """Every declared type is checked: a value from an agent-written script is never used as something it was not
    declared to be."""
    if ref not in values:
        raise RefError(Code.REF_UNRESOLVED, f"{ref} has no value in this run")
    raw = values[ref]
    if type_ == "int":
        if not _INT.fullmatch(raw):
            raise RefError(Code.REF_TYPE, f"{ref} is not an integer")
        return int(raw)
    if type_ == "str":
        if CONTROL.search(raw):
            raise RefError(Code.REF_TYPE, f"{ref} contains a control character")
        return raw
    if type_ == "path":
        return check_path(raw, ref)
    if not _NAME.fullmatch(raw) or raw in (".", ".."):
        raise RefError(Code.REF_TYPE, f"{ref} is not a plain name")
    return raw


def path_problem(value: str) -> Optional[str]:
    """Why `value` may not be used as a path, declared or resolved."""
    if not value.startswith("/"):
        return "is not an absolute path"
    if not _PATH_CHARS.fullmatch(value):
        return "contains characters outside [A-Za-z0-9_./@+:,=-]"
    if ".." in value.split("/"):
        return "contains a .. segment"
    return None


def check_path(value: str, what: str = "path") -> str:
    if why := path_problem(value):
        raise RefError(Code.REF_TYPE, f"{what} {why}")
    return value
