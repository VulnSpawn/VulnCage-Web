import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal, Mapping, Optional, TypeVar, Union, overload

from pydantic import Field, StrictInt, StrictStr, ValidationError

from vcw.core.oracle.canary.creds import CredFormat
from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.declaration.declared import Declared
from vcw.core.oracle.declaration.evidence import AnyEvidence
from vcw.core.oracle.declaration.facts import AdapterFacts, Binding, ComposeFacts, row_names
from vcw.core.oracle.declaration.plants import AnyPlant, Plant, Record
from vcw.core.oracle.declaration.triggers import AnyTrigger, Nobody, VictimBrowses
from vcw.core.oracle.declaration.values import InitOutput, Reference, facts_row_value
from vcw.core.oracle.sandbox.containers import Scheme
from vcw.prompt.adapter import sentences


class Entry(Declared):
    service: constraints.ServiceName
    port: constraints.Port
    protocol: Scheme = "http"


class Identity(Declared):
    role: Literal["user", "admin"]


class UsernameRule(Declared):
    charset: Optional[StrictStr] = None
    max_len: Optional[StrictInt] = None


class PasswordRule(Declared):
    min_len: Optional[StrictInt] = None
    require: Optional[tuple[Literal["upper", "lower", "digit", "symbol"], ...]] = None


class CredentialFormat(Declared):
    """What the application accepts for an account the oracle creates. Unset: the defaults of canary/creds.py."""
    username: Optional[UsernameRule] = None
    password: Optional[PasswordRule] = None
    email_domain: Optional[StrictStr] = None

    def generated(self) -> CredFormat:
        """The generator's format: what is unset here keeps its default there."""
        given = {"username_charset": self.username and self.username.charset,
                 "username_max_len": self.username and self.username.max_len,
                 "password_min_len": self.password and self.password.min_len,
                 "password_require": self.password and self.password.require or None,
                 "email_domain": self.email_domain}
        return CredFormat(**{k: v for k, v in given.items() if v is not None})


class BuiltinAccount(Declared):
    user: constraints.Text
    default_password: constraints.Text
    as_: constraints.Text = Field(alias="as")


class Precondition(Declared):
    what: constraints.Text
    advisory_quote: constraints.Text


class PublicValue(Declared):
    value: Reference
    why: constraints.Text


class TesterRole(Declared):
    role: constraints.Text
    why: constraints.Text


class ImageRef(Declared):
    tag: constraints.ImageTag
    digest: constraints.ImageDigest
    ref: constraints.GitRef


class Release(Declared):
    """The two builds are published images, not built from source."""
    image: constraints.ImageName
    affected: ImageRef
    fixed: ImageRef


# the adapter's deployment block, in the order its prompt has always had
P = TypeVar("P", bound=Plant)
FACTS_BLOCKS = ("category", "identities", "asset", "target", "client", "capability", "internal", "preconditions",
                "credential_format", "entry")


class Category(StrEnum):
    """The paper's name for each composition an oracle may be; never branched on."""
    READ = "read"
    CHANGE = "change"
    READ_AND_CHANGE = "read_and_change"
    INTERNAL_REQUEST = "internal_request"
    CODE_EXECUTION = "code_execution"
    VICTIM_BROWSER = "victim_browser"


class Oracle(Declared):
    schema_version: Literal[3] = 3
    category: Category
    entry: Entry
    plants: Annotated[tuple[AnyPlant, ...], Field(min_length=1)]
    trigger: AnyTrigger = Nobody()
    evidence: AnyEvidence
    identities: Mapping[constraints.IdentityName, Identity] = {}
    credential_format: Optional[CredentialFormat] = None
    builtin_accounts: tuple[BuiltinAccount, ...] = ()
    preconditions: tuple[Precondition, ...] = ()
    public: tuple[PublicValue, ...] = ()
    tester_role: Optional[TesterRole] = None
    normal_path: Optional[StrictStr] = None
    wait_s: constraints.WaitSeconds = 0
    release: Optional[Release] = None  # None: both builds are built from source

    def scripts(self) -> tuple[str, ...]:
        """The task's own scripts this oracle runs, each a file of the task's files. Every part is asked for its
        own (`Declared.task_scripts`), in the order the oracle holds them."""
        named = [name for part in self.components() for name in part.task_scripts()]
        return tuple(dict.fromkeys(named))

    def init_names(self) -> set[str]:
        """What the task's init script must print."""
        return {p.name for p in self.components() if isinstance(p, InitOutput)}

    @classmethod
    def parse(cls, raw: object) -> "Oracle":
        """Parses schema 3, converting a schema 2 file on load. Raises SpecError naming the wrong place in `raw`."""
        if not isinstance(raw, dict):
            raise constraints.SpecError("top level: must be an object")
        if raw.get("schema_version") == 2:  # the frozen releases
            from vcw.core.oracle.declaration import schema_legacy  # it builds this class
            try:
                return schema_legacy.convert(raw)
            except ValidationError as e:
                raise constraints.spec_error(e) from None
            except (KeyError, TypeError, ValueError, AttributeError) as e:  # not the shape schema 2 has
                raise constraints.SpecError(f"schema 2: {type(e).__name__}: {e}") from e
        try:
            return cls.model_validate(raw)
        except ValidationError as e:
            raise constraints.spec_error(e, raw) from None

    @classmethod
    def load(cls, path: Path) -> "Oracle":
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise constraints.SpecError(f"{path}: {e}") from None
        return cls.parse(raw)

    def to_json(self) -> str:
        return self.model_dump_json(exclude_none=True, indent=1) + "\n"

    @property
    def victim_delivery(self) -> Optional[str]:
        return self.trigger.delivery if isinstance(self.trigger, VictimBrowses) else None

    @overload
    def plant(self, name: str) -> Plant:
        ...

    @overload
    def plant(self, name: str, kind: Union[type[P], tuple[type[P], ...]]) -> P:
        ...

    def plant(self, name: str, kind: Union[type[Plant], tuple[type[Plant], ...]] = Plant) -> Plant:
        """`kind`: what the composition's rules have checked `name` to be."""
        return next(p for p in self.plants if p.name == name and isinstance(p, kind))

    def record(self, name: str) -> Record:
        """The record `name`: what an evidence part that judges a change refers to, and the only plant kind whose
        location the judgement reads back."""
        return self.plant(name, Record)

    def _facts_wheres(self, facts: ComposeFacts) -> dict[str, Optional[str]]:
        """Each plant's place in words; records of one name are told apart by their rows."""
        wheres = {p.name: p.facts_where(facts) for p in self.plants}
        shared = [(p.name, place) for p in self.plants if (place := p.facts_told_apart(facts)) is not None]
        apart = row_names([place for _, place in shared], facts_row_value)
        return {**wheres, **{name: w for (name, _), w in zip(shared, apart)}}

    def adapter_facts(self, work: Optional[Path] = None) -> AdapterFacts:
        """What the adapter is told about this deployment. `work`: the task's directory, whose compose file names
        the stores' databases."""
        facts = ComposeFacts.read(work)
        wheres = self._facts_wheres(facts)
        blocks = {"category": self.category.value,
                  "identities": {name: {"class": i.role} for name, i in self.identities.items()},
                  "preconditions": [{"what": p.what} for p in self.preconditions],
                  "credential_format": self.credential_format and self.credential_format.model_dump(
                      mode="json", exclude_none=True, exclude_defaults=True),
                  "entry": self.entry.model_dump()}
        for plant in self.plants:
            blocks.update(plant.facts_blocks(facts))
        blocks.update(self.evidence.facts_blocks(self, facts))
        blocks.update(self.trigger.facts_blocks(self.evidence, self))
        bindings = self.trigger.facts_bindings() + self.evidence.facts_bindings(self, wheres)
        fresh = [line for p in sorted(self.plants, key=lambda p: p.facts_fresh_last)
                 if (line := p.facts_fresh(wheres[p.name]))]
        if any("write_value" in b.kinds for b in bindings):
            fresh.append(sentences.FRESH_WRITE)
        return AdapterFacts({k: blocks[k] for k in FACTS_BLOCKS if blocks.get(k)},
                            tuple(bindings + [Binding(sentences.SEVERAL_FORMS)] if bindings else bindings),
                            tuple(dict.fromkeys(fresh)))
