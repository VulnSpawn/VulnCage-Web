import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Optional

import yaml

from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.planting.db.engines import is_mongo_image
from vcw.prompt import fill
from vcw.prompt.adapter import sentences


@dataclass(frozen=True)
class Binding:
    what: str
    kinds: tuple[str, ...] = ()


@dataclass(frozen=True)
class SharedPlace:
    """A plant whose place another plant of its kind may also name: the place in words, and the columns that
    select its own row there (empty where the place has no columns)."""
    where: str
    row: Mapping[str, object]


@dataclass(frozen=True)
class AdapterFacts:
    planted: dict  # the judge-facing blocks, as the adapter's prompt has always shown them
    bindings: tuple[Binding, ...]
    random_values: tuple[str, ...]

    def required_kinds(self) -> set[str]:
        return {k for b in self.bindings for k in b.kinds}

    def missing_kinds(self, declared: Iterable[str]) -> list[str]:
        return sorted(self.required_kinds() - set(declared))


_DB_ENV = ("MYSQL_DATABASE", "MARIADB_DATABASE", "POSTGRES_DB")
_ENV_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}")


@dataclass(frozen=True)
class ComposeFacts:
    """What the task's compose file settles about its stores."""
    mongo: frozenset = frozenset()
    databases: Mapping[str, str] = field(default_factory=dict)

    def database(self, store: str) -> Optional[str]:
        return self.databases.get(store)

    @classmethod
    def read(cls, work: Optional[Path]) -> "ComposeFacts":
        if work is None:
            return cls()
        path = Path(work) / "docker-compose.yml"
        try:
            compose = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as e:
            raise constraints.SpecError(f"{path}: {e}") from e
        services = compose.get("services") or {}
        mongo = frozenset(n for n, svc in services.items()
                          if isinstance(svc, dict) and is_mongo_image(str(svc.get("image", ""))))
        return cls(mongo, {name: db for name, svc in services.items() if (db := _database(svc))})


def _database(svc) -> Optional[str]:
    env = svc.get("environment") if isinstance(svc, dict) else None
    if isinstance(env, list):
        env = dict(str(e).split("=", 1) for e in env if "=" in str(e))
    for key in _DB_ENV:
        value = _ENV_DEFAULT.sub(lambda m: m.group(1), str((env or {}).get(key, "") or ""))
        if value and "$" not in value:
            return value
    return None


def row_names(places_: list[SharedPlace], shown) -> list[str]:
    """Places of one name are told apart by the row each selects."""
    out = []
    for place in places_:
        mine = place.row
        group = [p.row for p in places_ if p.where == place.where]
        differ = [c for c in mine if any(o.get(c) != mine[c] for o in group)]
        columns = ", ".join(f"{c} = {shown(mine[c])}" for c in differ)
        out.append(fill(sentences.ROW_NAME, name=place.where, columns=columns) if differ else place.where)
    return out
