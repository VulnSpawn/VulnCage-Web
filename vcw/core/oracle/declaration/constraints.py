import re
from typing import Annotated, Optional

from pydantic import AfterValidator, Field, StringConstraints, ValidationError

from vcw.core.oracle.canary.refs import CONTROL, path_problem
from vcw.core.oracle.planting.planter import VERIFIER_DIR
from vcw.utils.errors import Code, CodedError


class SpecError(CodedError, ValueError):
    def __init__(self, detail: str):
        super().__init__(Code.SPEC_INVALID, detail)


NO_OWNER = "none"  # an owner, never an identity
RESERVED_IDENTITIES = frozenset({"tester", "admin", "anonymous", NO_OWNER})
MAX_PAGES = 16

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# a path on TARGET: absolute, not protocol-relative, no whitespace, fragment or backslash
PAGE = re.compile(r"/(?!/)[^\s#\\]{0,511}")
JOIN_TYPES = ("path", "name")
DATABASE_TYPES = ("name", "str")


def _pattern(pattern: str) -> StringConstraints:
    return StringConstraints(strict=True, pattern=pattern)


ServiceName = Annotated[str, _pattern(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")]  # reaches a shell
NetworkName = Annotated[str, _pattern(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
FileName = Annotated[str, _pattern(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")]  # a plain file of the task's work dir
PyFileName = Annotated[str, _pattern(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.py$")]
Identifier = Annotated[str, _pattern(r"^[A-Za-z_][A-Za-z0-9_]*$")]  # a table, column, schema or database account
Name = Annotated[str, _pattern(r"^[a-z][a-z0-9_]*$")]  # an identity, a plant, a value a script prints
Perm = Annotated[str, _pattern(r"^0?[0-7]{3}$")]
ConfigKey = Annotated[str, _pattern(r"^[A-Za-z0-9_.:-]+$")]
ImageName = Annotated[str, _pattern(
    r"^(?:[a-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")]
ImageTag = Annotated[str, _pattern(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")]
ImageDigest = Annotated[str, _pattern(r"^sha256:[0-9a-f]{64}$")]
Port = Annotated[int, Field(strict=True, ge=1, le=65535)]
WaitSeconds = Annotated[int, Field(strict=True, ge=0, le=600)]


def check_path(value: str) -> str:
    if why := path_problem(value):
        raise ValueError(f"a path {why}")
    return value


def _flag_dir(value: str) -> str:
    check_path(value)
    if value.rstrip("/") == "/tmp":  # sticky: only the file's owner could delete or replace it
        raise ValueError(f"use {VERIFIER_DIR} (the verifier's own directory) for unconfined access, not /tmp")
    return value


def _one_line(value: str) -> str:
    if "\n" in value or "\r" in value:
        raise ValueError("must be a single line")
    return value


def _affix(value: str) -> str:
    if "/" in _one_line(value):
        raise ValueError("a file name has no slash")
    return value


def _text(value: str) -> str:
    if not value.strip():
        raise ValueError("must be a non-empty string")
    return value


def _literal(value: str) -> str:
    if not value or CONTROL.search(value):
        raise ValueError("a non-empty value without control characters")
    return value


def _git_ref(value: str) -> str:  # passed to git: no leading "-", no ".."
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./+-]{0,199}", value) or ".." in value:
        raise ValueError("must be a git tag, branch or commit name")
    return value


def _identity_name(value: str) -> str:
    if value in RESERVED_IDENTITIES:
        raise ValueError(f"{value} is a reserved identity name")
    return value


def _type_of(value) -> Optional[str]:
    return getattr(value, "type", None)


def _is_join(value) -> bool:
    return hasattr(value, "parts")


def _join_parts(parts: tuple) -> tuple:
    if not parts:
        raise ValueError("join takes a non-empty list")
    for i, part in enumerate(parts):
        if isinstance(part, str):
            if CONTROL.search(part):
                raise ValueError("join literals must not contain control characters")
            continue
        typ = _type_of(part)
        if typ is not None and typ not in JOIN_TYPES:
            raise ValueError(f"join accepts path and name references, not {typ}")
        if typ == "path" and i != 0:
            raise ValueError("a path reference may only be the first part of a join")
    return parts


def _path_value(value):
    """A literal path, a path reference, or a join that starts with / or a path reference."""
    if isinstance(value, str):
        return check_path(value)
    if isinstance(value, int):
        raise ValueError("a path, not a number")
    if _is_join(value):
        first = value.parts[0]
        if not (isinstance(first, str) and first.startswith("/")) and _type_of(first) != "path":
            raise ValueError("a joined path must start with / or a path reference")
    elif _type_of(value) != "path":
        raise ValueError("a path reference must have type path")
    return value


def _database_value(value):
    if isinstance(value, str) and _IDENTIFIER.fullmatch(value):
        return value
    if isinstance(value, (str, int)) or _is_join(value) or _type_of(value) not in DATABASE_TYPES:
        raise ValueError("a literal identifier or a single name / str reference")
    return value


def _pages(pages: tuple) -> tuple:
    if len(pages) > MAX_PAGES:
        raise ValueError(f"at most {MAX_PAGES} pages")
    if len(set(pages)) != len(pages):
        raise ValueError("a page is listed twice")
    for page in pages:
        if isinstance(page, str):
            if not PAGE.fullmatch(page):
                raise ValueError("each page is a path on TARGET starting with a single /")
        elif not _is_join(page):
            raise ValueError("each page is a path, or a join of a path and run values")
        else:
            first = page.parts[0]
            if not isinstance(first, str) or not first.startswith("/") or first.startswith("//"):
                raise ValueError("a joined page starts with a literal path beginning with a single /")
    return pages


StaticPath = Annotated[str, StringConstraints(strict=True), AfterValidator(check_path)]
FlagDir = Annotated[str, StringConstraints(strict=True), AfterValidator(_flag_dir)]
Line = Annotated[str, StringConstraints(strict=True), AfterValidator(_one_line)]
Affix = Annotated[str, StringConstraints(strict=True), AfterValidator(_affix)]
Text = Annotated[str, StringConstraints(strict=True), AfterValidator(_text)]
LiteralValue = Annotated[str, StringConstraints(strict=True), AfterValidator(_literal)]
GitRef = Annotated[str, StringConstraints(strict=True), AfterValidator(_git_ref)]
IdentityName = Annotated[Name, AfterValidator(_identity_name)]
join_parts = AfterValidator(_join_parts)
path_value = AfterValidator(_path_value)
database_value = AfterValidator(_database_value)
pages = AfterValidator(_pages)


class Invalid(ValueError):
    def __init__(self, at: str, why: str):
        super().__init__(f"{at}: {why}")


def _resolvable(node, key) -> bool:
    if isinstance(node, dict):
        return key in node
    return isinstance(node, list) and isinstance(key, int) and 0 <= key < len(node)


def at_path(loc: tuple, raw) -> str:
    """pydantic's location without the union tags it inserts: only what the input itself has."""
    out, node = "", raw
    for i, key in enumerate(loc):
        if not _resolvable(node, key):
            continue
        rest = loc[i + 1:]
        if rest and not _resolvable(node[key], rest[0]) and _resolvable(node, rest[0]):
            continue  # a tag that happens to be a field's name too
        node = node[key]
        out += f"[{key}]" if isinstance(key, int) else (f".{key}" if out else str(key))
    return out


_SCALAR_ARMS = ("string_type", "int_type", "literal_error")


def spec_error(e: ValidationError, raw=None) -> SpecError:
    """`raw`: the input the model was validated from. None: one object built by hand (a schema 2 file's part), whose
    place is then its class and field."""
    errors = e.errors()
    # an object offered where a string or a number may also stand: report what is wrong with the object
    inside = [x for x in errors if not (x["type"] in _SCALAR_ARMS and isinstance(x.get("input"), (dict, list)))]
    first = (inside or errors)[0]
    msg = first["msg"].removeprefix("Value error, ")
    if raw is None:
        return SpecError(f"{'.'.join([e.title, *map(str, first['loc'])])}: {msg}")
    at = at_path(first["loc"], raw)
    if first["type"] == "missing":
        at = f"{at}.{first['loc'][-1]}" if at else str(first["loc"][-1])
    return SpecError(f"{at or 'top level'}: {msg}")
