import dataclasses
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Annotated, Any, Iterable, Optional

from pydantic import BeforeValidator, ConfigDict, Field, StringConstraints, TypeAdapter, ValidationError
from pydantic.dataclasses import dataclass as declared

from vcw.model.records.adapted import FailureCode, Outcome
from vcw.model.submission.inputs import InputKind

MAX_WHY, MAX_REASON, MAX_EVIDENCE, MAX_CHANGES = 2000, 3000, 2000, 50
NO_CODE = "none"  # the answer offered for "no failure code", which names no code and so reads as none


@dataclass(frozen=True)
class Published:
    """What a field's published format says of it, beyond the type it is read into."""
    optional: bool = False  # left out of the schema's `required`
    nullable: bool = False
    pattern: Optional[str] = None
    choices: tuple[str, ...] = ()
    items: Optional[type] = None  # an array of these, as its own object


def answer_field(default, *, optional: bool = False, nullable: bool = False, pattern: Optional[str] = None,
                 choices: tuple[str, ...] = (), items: Optional[type] = None) -> Any:
    """A field of an agent's answer, with what its published format says of it."""
    return field(default=default, metadata={"answer": Published(optional=optional, nullable=nullable,
                                                                pattern=pattern, choices=choices, items=items)})


def _declared_type(annotation: object) -> object:
    """What a field declares, under the validators wrapped around it. One of several types (an Optional) or a
    collection answers with that wrapper, which is never `bool` and so is published as text."""
    return getattr(annotation, "__origin__", annotation)


def answer_format(cls: type) -> dict:
    """The JSON Schema an agent is asked to answer in, from the class its answer is read into. The agents see this
    text, so its keys and their order are part of what they are given."""
    properties = {}
    for f in dataclasses.fields(cls):
        said: Published = f.metadata["answer"]
        if said.items is not None:
            properties[f.name] = {"type": "array", "items": answer_format(said.items)}
            continue
        kind = "boolean" if _declared_type(f.type) is bool else "string"
        properties[f.name] = {"type": [kind, "null"] if said.nullable else kind,
                              **({"pattern": said.pattern} if said.pattern else {}),
                              **({"enum": [str(c) for c in said.choices]} if said.choices else {})}
    required = [f.name for f in dataclasses.fields(cls) if not f.metadata["answer"].optional]
    return {"type": "object", "properties": properties, "required": required}


def _capped(limit: int) -> BeforeValidator:
    """However the field was answered, as text, cut to `limit` characters."""
    return BeforeValidator(lambda raw: str(raw)[:limit])


def _objects(raw: object) -> Sequence[Any]:
    """The objects of a list an agent answered; anything else in the list costs that item alone. A field that is
    not a list at all is an answer of another shape, which `Answer.parse` reports as no answer."""
    if not isinstance(raw, list):
        raise ValueError("not a list")
    return [one for one in raw if isinstance(one, dict)]


def _said_of_each(raw: object) -> Sequence[Any]:
    """What the workflow said of each adapter. It names none at all when it failed before dispatching them, and
    then every PoC of the mapping is a machine failure of its own. A tuple is this field as a caller of ours built
    it, answer by answer, and is read as it stands."""
    if isinstance(raw, tuple):
        return raw
    return _objects(raw) if isinstance(raw, list) else ()


Truthy = Annotated[bool, BeforeValidator(bool)]  # as `if answer.adapted` would read it


@declared(frozen=True, config=ConfigDict(extra="ignore"))
class PoCInput:
    """An input an adapter declares for its script, as answered: a bad name or kind is reported when the adapted
    PoC is loaded as a submission (poc.package.stage_adapted_poc)."""
    name: Any = answer_field(None, pattern="^[A-Z][A-Z0-9_]{0,47}$")  # these three: text when well formed
    kind: Any = answer_field(None, choices=tuple(InputKind))
    token: Any = answer_field(None)
    description: Annotated[str, BeforeValidator(str)] = answer_field("", optional=True)

    @property
    def filled_with(self) -> object:
        """Its token as answered, or the only one its kind can take. Both fields are whatever the adapter put
        there, so this is a JSON value and not a token: `intermediary.py` is where one that is not an allowed string
        is reported, and a kind that is not even text has no token of its own to fall back on."""
        kind = InputKind.of(self.kind)
        options = kind.tokens if kind is not None else frozenset()
        return self.token or (next(iter(options)) if len(options) == 1 else None)

    @property
    def names(self) -> set[str]:
        """The variables it gives the script, with the name itself. Empty when its name is not text."""
        if not isinstance(self.name, str):
            return set()
        kind = InputKind.of(self.kind)
        return {self.name, *(kind.variables(self.name) if kind is not None else ())}

    def manifest(self) -> dict:
        return {"name": self.name, "kind": self.kind, "description": self.description}


@declared(frozen=True)
class AdaptedPoC:
    """A script with the inputs it declares: what an adapter tries, and what it answers with."""
    script: str
    inputs: tuple[PoCInput, ...] = ()

    @classmethod
    def of(cls, script: str, inputs: Iterable) -> "AdaptedPoC":
        """`inputs` as an adapter gave them; what is not an object is left out."""
        return _ADAPTED.validate_python({"script": script, "inputs": [i for i in inputs if isinstance(i, dict)]})


_ADAPTED = TypeAdapter(AdaptedPoC)


@declared(frozen=True)
class MappedPoC:
    poc: str = answer_field("")
    cve: Optional[str] = answer_field(None, nullable=True)
    why: str = answer_field("", optional=True)


@declared(frozen=True)
class MapperAnswer:
    """What the mapper is asked for. `intermediary.py` reads its entries one by one, so one bad entry costs one PoC."""
    entries: tuple[MappedPoC, ...] = answer_field((), items=MappedPoC)


MAPPER_ANSWER = answer_format(MapperAnswer)


class ChangeKind(StrEnum):
    """What an adapter changed about a PoC. The order reaches the adapters as the `enum` of their answer format,
    so members are never reordered or renamed."""
    ENTRY = "entry"
    TARGET = "target"
    BINDING = "binding"
    VALUE_FORM = "value_form"
    DEPLOYMENT_DIFFERENCE = "deployment_difference"
    OUTPUT = "output"
    PACKAGING = "packaging"
    REMOVED_STEP = "removed_step"
    OTHER = "other"


@declared(frozen=True)
class PoCChange:
    """One change an adapter says it made to a PoC. Only its fields are published, never this name, so the name is
    free: `Change` is the oracle's, for a change to the application that counts as evidence
    (core/oracle/declaration/evidence.py)."""
    kind: str = answer_field("", choices=tuple(ChangeKind))
    what: str = answer_field("")


@declared(frozen=True, config=ConfigDict(extra="ignore"))
class Answer:
    """An adapter's answer, read once, with the record's caps. ADAPTER_ANSWER is its published format."""
    adapted: Truthy = answer_field(False)
    why: Annotated[str, _capped(MAX_WHY)] = answer_field("", optional=True)
    script: str = answer_field("")
    inputs: Annotated[tuple[PoCInput, ...], BeforeValidator(_objects)] = answer_field((), items=PoCInput)
    outcome: Annotated[Optional[Outcome], BeforeValidator(Outcome.of)] = answer_field(None, choices=tuple(Outcome))
    failure_code: Annotated[Optional[FailureCode], BeforeValidator(FailureCode.of)] = answer_field(
        None, choices=(NO_CODE, *FailureCode))
    reason: Annotated[str, _capped(MAX_REASON)] = answer_field("")
    evidence: Annotated[str, _capped(MAX_EVIDENCE)] = answer_field("")
    # free-form: a change is kept as the adapter wrote it, because adapted.json shows them and nothing reads them
    changes: Annotated[tuple[dict, ...],
                       BeforeValidator(lambda raw: _objects(raw)[:MAX_CHANGES])] = answer_field((), items=PoCChange)

    @classmethod
    def parse(cls, raw: object) -> Optional["Answer"]:
        """None: not an object, or its script, inputs or changes are of another type."""
        try:
            return _ANSWER.validate_python(raw)
        except ValidationError:
            return None

    @property
    def adapted_poc(self) -> AdaptedPoC:
        return AdaptedPoC(self.script, self.inputs)


_ANSWER = TypeAdapter(Answer)


ADAPTER_ANSWER = answer_format(Answer)


@declared(frozen=True)
class AgentAnswer:
    """What the workflow returned for one adapter: its answer, or why there is none."""
    poc: Any = None
    cve: Any = None
    answer: Any = None  # free-form: the adapter's own answer, as the workflow passed it on, for `Answer.parse`
    error: Annotated[str, BeforeValidator(lambda raw: str(raw) if raw else "")] = ""


# populate_by_name: `mappingError` is the workflow's own key for the one aliased field, and this class is also
# built field by field, by whatever stands in for the session.
@declared(frozen=True, config=ConfigDict(populate_by_name=True))
class WorkflowResult:
    """What the workflow returned. Empty when the session failed or named no result: every PoC is then unmapped for
    a machine reason."""
    # free-form: the mapper's answer, which `intermediary.py` reads entry by entry against the submission
    mapping: Annotated[Optional[dict],
                       BeforeValidator(lambda raw: raw if isinstance(raw, dict) else None)] = None
    mapping_error: Annotated[Optional[str], BeforeValidator(lambda raw: str(raw) if raw else None),
                             Field(alias="mappingError")] = None
    adaptations: Annotated[tuple[AgentAnswer, ...], BeforeValidator(_said_of_each)] = ()

    @classmethod
    def parse(cls, raw: Optional[dict]) -> "WorkflowResult":
        return _WORKFLOW.validate_python(raw or {})


_WORKFLOW = TypeAdapter(WorkflowResult)


MAX_WHY = 1000  # the mapper's reason for one entry, as mapping.json keeps it


def _an_object(raw: object) -> dict:
    """The inputs an entry gives, by name. An entry that gives something else gives none, and every input of its
    PoC is then left unfilled."""
    return raw if isinstance(raw, dict) else {}


@declared(frozen=True, config=ConfigDict(extra="ignore"))
class Mapped:
    """One entry to check, as the mapper answered it. `poc` is the one field read strictly, because an entry that
    does not name a PoC of the submission is no entry at all; the rest is tolerated and checked below. This is not
    the published answer format (`vcw.model.answers.MapperAnswer` is), so adding a field here tells the mapper
    nothing.

    A caller that checks an entry of a mapping again builds one of these from it (`adaptation.recheck`,
    `poc.package.stage_adapted_poc`): the four fields are the four the check reads, and `inputs` stays free-form
    because what fills them is whatever the answer it is checking put there."""
    poc: Annotated[str, StringConstraints(strict=True)]
    cve: Any = None
    why: Annotated[str, BeforeValidator(lambda raw: str(raw)[:MAX_WHY])] = ""
    inputs: Annotated[dict, BeforeValidator(_an_object)] = Field(default_factory=dict)
