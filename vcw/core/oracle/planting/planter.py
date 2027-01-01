from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, Mapping, Optional, Sequence

from vcw.utils import docker_compose
from vcw.utils.errors import SetupError

if TYPE_CHECKING:
    from vcw.core.oracle.planting.flagfile import FlagFilePlanter


@dataclass(frozen=True)
class Observation:
    """`unknown` means no definite answer: the caller fails."""

    state: Literal["value", "absent", "unknown"]
    text: str = field(default="", repr=False)

    def holds(self, value: str) -> bool:
        return self.state == "value" and bool(value) and value in self.text


@dataclass
class PlantState:
    """What one deployment's planters created and share. A deployment plants and reads on one thread."""
    flag_dirs: set[tuple[str, str]] = field(default_factory=set)  # (service, dir)
    # (service, path) -> the planters that wrote a line in that flag file; each one holds the line it wrote
    flag_files: dict[tuple[str, str], list["FlagFilePlanter"]] = field(default_factory=dict)
    flag_tables: dict[tuple, set] = field(default_factory=dict)  # (store, place) -> the rows pinned in it
    # rows the db planters pinned: a create check leaves them out, so another plant's row never reads as new
    pins: dict[tuple, list[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class Ctx:
    project: docker_compose.Project
    values: Mapping[str, str]  # init.* / plant.* / id.* / run.* for reference resolution
    timeout: float = 60
    state: PlantState = field(default_factory=PlantState, compare=False, repr=False)


# The directory the oracle creates in a service to plant in: new every run, so whatever is in it is the
# oracle's own and the application may write there freely. A task may name another directory it owns.
VERIFIER_DIR = "/bench"


# How a planter's shell snippet says "the path is not there", as distinct from any other failure
ABSENT_RC = 3
ABSENT_MARK = "__vcw_absent__"


def run_in(ctx: Ctx, service: str, argv: Sequence[str], *, user: str = "0", stdin: Optional[str] = None,
           env: Optional[Mapping[str, str]] = None) -> docker_compose.Result:
    return ctx.project.exec(service, argv, user=user, stdin=stdin, env=env, timeout=ctx.timeout, privileged=True)


@dataclass(frozen=True)
class TableMember:
    """A member planted into a table whose other columns can be listed: where the table is, and which of its
    columns this member covers (None where the member creates a whole row instead of writing one column)."""
    store: str
    table: str
    column: Optional[str]


class Planter(ABC):
    plant_outs: Mapping[str, str] = MappingProxyType({})  # plant.* values the task's own scripts printed

    @abstractmethod
    def plant(self, ctx: Ctx, value: str) -> None:
        ...

    @abstractmethod
    def check(self, ctx: Ctx) -> Observation:
        ...

    def liveness(self, ctx: Ctx) -> Optional[bool]:
        """Whether what the location stands for still works; None where nothing can stop working."""
        return None

    def table_member(self) -> Optional[TableMember]:
        """Its table and the column it covers, where it plants into a table that has columns of its own; None
        where it does not, and then `judging.coverage` has nothing to report about it."""
        return None

    def columns(self, ctx: Ctx) -> list[str]:
        """Every column of its table. Only asked of a planter whose `table_member` is not None."""
        raise NotImplementedError(f"{type(self).__name__} has no table of its own")


@dataclass(frozen=True)
class Placed:
    """One plant in the deployment. `planter` reads it again; `before` is its reading before the script."""
    planter: Optional[Planter]
    before: Observation
    value: Optional[str] = None  # what was planted or extracted; a secret, never recorded
    outputs: Mapping[str, str] = field(default_factory=dict)  # plant.* values the task's scripts printed
    extracted: bool = False  # `value` is the application's own, read from it: checked against the task's files
    baseline: int = 0  # a signer's execution markers before the script

    @property
    def secret(self) -> str:
        """`value` where the evidence reads it: a plant whose value is read always generates one, so None here is
        an oracle that judges a plant that planted nothing."""
        if self.value is None:
            raise ValueError("evidence of a value that was never planted")
        return self.value


class PlantError(SetupError, RuntimeError):
    pass


def observe(planter: Planter, ctx: Ctx) -> Observation:
    try:
        return planter.check(ctx)
    except (docker_compose.CommandError, PlantError) as e:
        return Observation("unknown", f"{e.code}: {e.detail}"[-300:])
    except (OSError, ValueError) as e:
        return Observation("unknown", f"{type(e).__name__}: {e}"[-300:])
