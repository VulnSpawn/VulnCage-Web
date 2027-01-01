from abc import ABC, abstractmethod
from typing import Annotated, ClassVar, Literal, Mapping, Optional, Union

from pydantic import Field, StrictInt, StrictStr

from vcw.core.oracle.canary import refs
from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.declaration.declared import Declared
from vcw.prompt import fill
from vcw.prompt.adapter import sentences


class RunValue(Declared, ABC):
    """A value of one run, by the dotted name the run's values and the task's scripts know it by."""
    type: Optional[str] = None  # None where it is merely named (public): then read as a string

    @property
    @abstractmethod
    def ref(self) -> str:
        ...

    def resolve(self, values: Mapping[str, str]) -> Union[int, str]:
        return refs.typed(self.ref, self.type or "str", values)


class InitOutput(RunValue):
    """What the task's init script prints: an id of a row it created, a path."""
    kind: Literal["init"] = "init"
    name: constraints.Name
    type: Optional[Literal["int", "str", "path", "name"]] = None

    @property
    def ref(self) -> str:
        return f"init.{self.name}"


class IdentityField(RunValue):
    """The generated user name or email of a declared identity."""
    kind: Literal["identity"] = "identity"
    identity: constraints.Name
    field: Literal["user", "email"]
    type: Optional[Literal["str", "name"]] = None

    @property
    def ref(self) -> str:
        return f"id.{self.identity}.{self.field}"


class PlantOutput(RunValue):
    """What the task's plant script prints."""
    kind: Literal["plant"] = "plant"
    name: constraints.Name
    type: Optional[Literal["int", "str", "path", "name"]] = None

    @property
    def ref(self) -> str:
        return f"plant.{self.name}"


class RunNonce(RunValue):
    kind: Literal["nonce"] = "nonce"
    type: ClassVar[None] = None
    ref: ClassVar[str] = "run.nonce"


Reference = Annotated[Union[InitOutput, PlantOutput, IdentityField, RunNonce], Field(discriminator="kind")]


class Join(Declared):
    kind: Literal["join"] = "join"
    parts: Annotated[tuple[Union[StrictStr, Reference], ...], constraints.join_parts]

    def resolve(self, values: Mapping[str, str]) -> str:
        return "".join(str(refs.resolve(part, values)) for part in self.parts)


Value = Union[StrictStr, StrictInt, Annotated[Union[Reference, Join], Field(discriminator="kind")]]
PathValue = Annotated[Value, constraints.path_value]
DatabaseValue = Annotated[Value, constraints.database_value]
Columns = Mapping[constraints.Identifier, Value]


def facts_value(v: Value) -> object:
    """A value as the adapter's deployment block writes it."""
    if isinstance(v, (str, int)):
        return v
    if isinstance(v, Join):
        return {"join": [facts_value(p) for p in v.parts]}
    return {"ref": v.ref, **({"type": v.type} if v.type else {})}


def facts_row_value(v: Value) -> str:
    return repr(v) if isinstance(v, (str, int)) else repr(facts_value(v)) if isinstance(v, Join) \
        else fill(sentences.SETUP_VALUE, ref=v.ref)


def facts_page(page: Value) -> object:
    if not isinstance(page, Join):
        return facts_value(page)
    return "".join(p if isinstance(p, str) else sentences.TESTER_USER if p.ref == "id.tester.user" else f"<{p.ref}>"
                   for p in page.parts)
