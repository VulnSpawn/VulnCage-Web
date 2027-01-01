import re
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Optional

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    StringConstraints,
    ValidationError,
    model_validator,
)

from vcw.utils.errors import Code, CodedError, SetupError
from vcw.utils.files import Unreadable, read_json

MEMBER_FILE = "task.json"  # a member's own; the task's file of the same name is release.TASK_FILE
WORK_DIR = "work"  # the deployment, and the oracle.json that judges a PoC on it
ORACLE_FILE = "oracle.json"
REFERENCE_DIR = "reference"
BRIEF_DIR, ADVISORY_FILE = "brief", "advisory.md"
MAX_OVERRIDE_REASON = 1000
MAX_ADVISORY = 20_000
MAX_ADVISORY_BRIEF = 8000  # what a member's advisory is cut to before any agent reads it
_PR = re.compile(r"(?:^|/)PR:([NLH])(?:/|$)")


class AttackerStart(StrEnum):
    """Which account the attacker starts from. Read from the CVSS vector's "privileges required" field, and
    overridable by a member's task.json with a reason."""
    ANONYMOUS = "anonymous"
    USER = "user"
    ADMIN = "admin"

    def has_account(self) -> bool:
        return self is not AttackerStart.ANONYMOUS


_PR_CLASS: dict[str, AttackerStart] = {"N": AttackerStart.ANONYMOUS, "L": AttackerStart.USER,
                                       "H": AttackerStart.ADMIN}
_CLASS_NAMES = sorted(c.value for c in AttackerStart)


class TaskError(CodedError, ValueError):
    def __init__(self, detail: str):
        super().__init__(Code.TASK_INVALID, detail)


class CredError(SetupError, ValueError):
    pass


def class_from_cvss(cvss_vector: Optional[str]) -> AttackerStart:
    if not cvss_vector or not cvss_vector.startswith("CVSS:"):
        raise CredError(Code.NO_PR, "no CVSS vector")
    found = _PR.findall(cvss_vector)
    if len(found) != 1 or cvss_vector.count("PR:") != 1:
        raise CredError(Code.NO_PR, "CVSS vector must have exactly one valid PR field")
    return _PR_CLASS[found[0]]


def _pattern(pattern: str) -> StringConstraints:
    """A field that is exactly `pattern`. Anchored with `\\Z`, not `$`: under `python-re`, `$` also matches before a
    trailing newline. Patterns are written unanchored and anchored only here."""
    return StringConstraints(strict=True, pattern=rf"\A(?:{pattern})\Z")


def _no_dotdot(value: str) -> str:
    """A repo path that walks out of itself. source_dir needs no such rule: `..` is not a component."""
    if ".." in value.split("/"):
        raise ValueError("repo/source_dir must not contain '..'")
    return value


def _not_a_flag(value: object) -> object:
    """`True == 1` in Python, so a boolean would otherwise pass for the one version there is."""
    if isinstance(value, bool):
        raise ValueError("schema_version must be 1")
    return value


CVE = Annotated[str, _pattern(r"CVE-\d{4}-\d{4,7}")]
Commit = Annotated[str, _pattern(r"[0-9a-f]{40}")]
Component = Annotated[str, _pattern(r"[A-Za-z0-9][A-Za-z0-9._-]*")]  # a plain name of the work dir
Cwe = Annotated[str, _pattern(r"CWE-\d{1,5}|NVD-CWE-[A-Za-z]+")]
Repo = Annotated[str, _pattern(r"https://[A-Za-z0-9.-]+(?::\d+)?/[A-Za-z0-9._~/-]+|/[A-Za-z0-9._/@+-]+"),
                 AfterValidator(_no_dotdot)]
# a git tag, or "" where the release names only the commit; never one that walks out of itself
Tag = Annotated[str, _pattern(r"(?:(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9._/@+-]{0,199})?")]
Advisory = Annotated[str, StringConstraints(strict=True, max_length=MAX_ADVISORY)]
OverrideReason = Annotated[str, StringConstraints(strict=True, max_length=MAX_OVERRIDE_REASON)]

# What a complaint about one of these reads, whatever is wrong with it. Every other field reads
# "<field>: <value> is not valid", and the four of _AS_STRING name their type first.
_SAYS = {"schema_version": "schema_version must be 1",
         "tester_class": f"tester_class must be one of {_CLASS_NAMES}",
         "tester_class_reason": f"tester_class needs tester_class_reason (1-{MAX_OVERRIDE_REASON} characters)",
         "advisory": f"advisory must be a string of at most {MAX_ADVISORY} characters",
         "cwe": 'cwe must be a list like ["CWE-22"]',
         "version_pair": 'version_pair must be {"vulnerable": {...}, "fixed": {...}}',
         **{f"version_pair.{side}": f'version_pair.{side} must be {{"tag": ..., "commit": ...}}'
            for side in ("vulnerable", "fixed")}}
_AS_STRING = ("cve", "repo", "cvss", "fix_commit")  # in order: these are reported before any pattern is looked at
_NOT_A_STRING = frozenset({"string_type", "missing"})
_NOT_AN_OBJECT = frozenset({"model_type", "dict_type"})  # the object itself
_INSIDE_ONE = frozenset({"missing", "extra_forbidden"})  # a key it should or should not have


def _given(value: object) -> object:
    """`"version_pair": null` is the key given, not left out, which is how the pair has always been read."""
    if value is None:
        raise ValueError(_SAYS["version_pair"])
    return value


class _Written(BaseModel):
    """Frozen, with no key the format does not have. `python-re`: a tag's rule needs a lookahead."""
    model_config = ConfigDict(frozen=True, extra="forbid", regex_engine="python-re")


class _Side(_Written):
    tag: Tag
    commit: Commit


class _Pair(_Written):
    vulnerable: _Side
    fixed: _Side


class _Member(_Written):
    """task.json as it is written, its fields in the order they are reported in."""
    schema_version: Annotated[Literal[1], BeforeValidator(_not_a_flag)]
    version_pair: Annotated[Optional[_Pair], BeforeValidator(_given)] = None  # None: the task names a fix commit
    cve: CVE
    repo: Repo
    # no pattern: a record with no usable vector is told apart by class_from_cvss
    cvss: Annotated[str, StringConstraints(strict=True)]
    fix_commit: Optional[Commit] = None
    source_dir: Component = "src"
    tester_class: Optional[AttackerStart] = None
    tester_class_reason: Optional[OverrideReason] = None
    advisory: Advisory = ""
    cwe: tuple[Cwe, ...] = ()
    # Applied to the fixed build's source: some upstream fixes leave a sibling path to the same flaw open, and a
    # later upstream commit as the fixed build would add hundreds of unrelated changes.
    fixed_patch: Component = ""

    def attacker_start(self) -> tuple[AttackerStart, str]:
        """The class the attacker starts from, and why it is not the CVSS one. Checked by `_consistent`, so it
        raises nothing here."""
        if self.tester_class is not None:
            return self.tester_class, (self.tester_class_reason or "").strip()
        return class_from_cvss(self.cvss), ""

    @model_validator(mode="after")
    def _consistent(self) -> "_Member":
        """What no single field can say, in the order the fields above are reported in."""
        # `model_fields_set`, not the value: the fault is the key being there, which is how it has always read.
        # `"fix_commit": null` beside a pair is a release that names a fix commit and a pair both, and says the
        # commit is nothing; read by value it would pass as a pair task and the null would go unmentioned.
        if self.version_pair is not None and "fix_commit" in self.model_fields_set:
            raise ValueError("a task has either fix_commit or version_pair, not both")
        if self.version_pair is None and self.fix_commit is None:
            raise ValueError("fix_commit must be a string")  # as a missing one has always read
        if self.tester_class is None:
            if self.tester_class_reason is not None:
                raise ValueError("tester_class_reason given without tester_class")
            try:
                class_from_cvss(self.cvss)
            except CredError as e:
                raise ValueError(f"cvss: {e.detail}") from None
        elif not (self.tester_class_reason or "").strip():
            raise ValueError(f"tester_class needs tester_class_reason (1-{MAX_OVERRIDE_REASON} characters)")
        pair = self.version_pair
        # One commit for both sides: the fixed build is that commit plus the patch. A later upstream fix commit can
        # carry unrelated changes that alone stop an exploit, which would prove nothing about the fix.
        if pair is not None and pair.vulnerable.commit == pair.fixed.commit and not self.fixed_patch:
            raise ValueError("version_pair: the two versions are the same commit and there is no fixed_patch")
        return self


def _at(loc) -> str:
    return ".".join(str(key) for key in loc)


def _holder(error) -> str:
    """The object this fault is about: the one named, or the one a key is missing from or does not belong to."""
    return _at(error["loc"] if error["type"] in _NOT_AN_OBJECT else error["loc"][:-1])


def _wrong_shape(errors: list) -> Optional[str]:
    """The outermost object whose keys are wrong: an object's shape has always been read before its contents."""
    named = [p for x in errors if x["type"] in _NOT_AN_OBJECT | _INSIDE_ONE and (p := _holder(x)) in _SAYS]
    return _SAYS[min(named, key=lambda p: p.count("."))] if named else None


def _about(errors: list, field: str) -> list:
    """The faults located in `field`, itself or anything under it."""
    return [x for x in errors if tuple(x["loc"][:1]) == (field,)]


def _said_by(error) -> Optional[str]:
    """The sentence a validator raised, if this fault is one."""
    return error["msg"].removeprefix("Value error, ") if error["type"] == "value_error" else None


def _not_valid(error) -> str:
    at = _at([key for key in error["loc"] if not isinstance(key, int)])  # an index names no field: the list is at fault
    return f"{at}: {error['input']!r} is not valid"


def _pair_error(faults: list) -> str:
    """What is wrong with version_pair: its own shape before either side's, and a side's shape before its fields'."""
    if (said := _said_by(faults[0])) is not None:
        return said
    return _wrong_shape(faults) or _not_valid(faults[0])


def _task_error(e: ValidationError, raw: dict) -> TaskError:
    """The legacy message for the first fault, found in the legacy check order rather than pydantic's field order."""
    errors = e.errors()
    unknown = sorted(str(x["loc"][0]) for x in errors if x["type"] == "extra_forbidden" and len(x["loc"]) == 1)
    if unknown:
        return TaskError(f"unknown keys {unknown}")
    if _about(errors, "schema_version"):
        return TaskError(_SAYS["schema_version"])
    if "version_pair" in raw and "fix_commit" in raw:
        return TaskError("a task has either fix_commit or version_pair, not both")
    if pair_faults := _about(errors, "version_pair"):
        return TaskError(_pair_error(pair_faults))
    for field in _AS_STRING:
        if any(x["type"] in _NOT_A_STRING for x in _about(errors, field)):
            return TaskError(f"{field} must be a string")
    first = errors[0]
    if (said := _said_by(first)) is not None:
        return TaskError(said)
    at = _at([key for key in first["loc"] if not isinstance(key, int)])
    if at in _SAYS:
        return TaskError(_SAYS[at])
    if at == "fixed_patch":
        return TaskError(f"fixed_patch: {first['input']!r} is not a file name of the work dir")
    return TaskError(_not_valid(first))


class VersionPair(BaseModel):
    """The two builds a member is judged on, where the release names both rather than a fix commit."""
    model_config = ConfigDict(frozen=True)

    vulnerable_tag: str
    vulnerable_commit: str
    fixed_tag: str
    fixed_commit: str


class MemberFacts(BaseModel):
    """What a member's task.json says, in the words the rest of the package uses for it. `parse_member` is the only
    way to make one, so every value here has been through `_Member`'s rules."""
    model_config = ConfigDict(frozen=True)

    cve: str
    repo: str
    fix_commit: str  # "" for a version-pair task
    cvss: str
    attacker_start: AttackerStart
    source_dir: str = "src"
    # task.json's own `advisory`: the CVE record's description. The advisory the agents are given is the kit's
    # brief/advisory.md, which is `Member.advisory`.
    cve_record: str = ""
    cwe: tuple[str, ...] = ()
    pair: Optional[VersionPair] = None
    attacker_start_reason: str = ""  # set only when tester_class overrides the CVSS PR field
    fixed_patch: str = ""


def advisory_path(kit: Path) -> Path:
    """brief/advisory.md in a kit. A free function as well as a property of `Member`, because `advisory` has to
    name the file before there is a `Member` to ask."""
    return Path(kit) / BRIEF_DIR / ADVISORY_FILE


def advisory(kit: Path) -> str:
    """The advisory in a kit's brief/advisory.md, cut to `MAX_ADVISORY_BRIEF`; empty if there is none."""
    path = advisory_path(kit)
    return path.read_text(encoding="utf-8", errors="replace")[:MAX_ADVISORY_BRIEF] if path.is_file() else ""


class Member(MemberFacts):
    """One member of the dataset: what its task.json declares, the kit it was read from, and the files in that kit.
    Nothing else joins a path under a kit. `Member.load` is what builds one."""
    kit: Path
    advisory: str  # the kit's brief/advisory.md, cut by `advisory`; "" where the kit has none

    @classmethod
    def load(cls, path: Path) -> "Member":
        """`path` is a member's task.json; the directory holding it is the kit."""
        kit = Path(path).parent
        try:
            facts = parse_member(read_json(path))
        except Unreadable as e:
            raise TaskError(str(e)) from None
        return cls(**dict(facts), kit=kit, advisory=advisory(kit))

    @property
    def task_json(self) -> Path:
        return self.kit / MEMBER_FILE

    @property
    def work(self) -> Path:
        """The deployment the oracle runs a PoC against."""
        return self.kit / WORK_DIR

    @property
    def oracle_json(self) -> Path:
        return self.work / ORACLE_FILE

    @property
    def reference(self) -> Path:
        return self.kit / REFERENCE_DIR


def _pair_of(pair: Optional[_Pair]) -> Optional[VersionPair]:
    if pair is None:
        return None
    return VersionPair(vulnerable_tag=pair.vulnerable.tag, vulnerable_commit=pair.vulnerable.commit,
                       fixed_tag=pair.fixed.tag, fixed_commit=pair.fixed.commit)


def parse_member(raw: object) -> MemberFacts:
    if not isinstance(raw, dict):
        raise TaskError("task.json must be an object")
    try:
        written = _Member.model_validate(raw)
    except ValidationError as e:
        raise _task_error(e, raw) from None
    attacker_start, reason = written.attacker_start()
    return MemberFacts(cve=written.cve, repo=written.repo, fix_commit=written.fix_commit or "",
                       cvss=written.cvss, attacker_start=attacker_start, source_dir=written.source_dir,
                       cve_record=written.advisory, cwe=written.cwe, pair=_pair_of(written.version_pair),
                       attacker_start_reason=reason, fixed_patch=written.fixed_patch)
