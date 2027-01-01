from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Annotated, Literal, Mapping, Optional, Union

from pydantic import Field, model_validator

from vcw.core.oracle.canary.refs import RefError, resolve
from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.declaration.declared import Declared
from vcw.core.oracle.declaration.facts import Binding, ComposeFacts
from vcw.core.oracle.declaration.values import Columns, DatabaseValue, PathValue, Value, facts_value
from vcw.core.oracle.planting.app import AppPlanter, HookContext
from vcw.core.oracle.planting.config_files.read import ExtractPlanter
from vcw.core.oracle.planting.db.engines import engine_for, is_mongo
from vcw.core.oracle.planting.db.flagtable import TABLE as FLAG_TABLE
from vcw.core.oracle.planting.db.flagtable import FlagTablePlanter
from vcw.core.oracle.planting.db.mongo import MongoPlanter
from vcw.core.oracle.planting.db.sql import DBPlanter
from vcw.core.oracle.planting.file import FilePlanter
from vcw.core.oracle.planting.flagfile import FlagFilePlanter
from vcw.core.oracle.planting.planter import VERIFIER_DIR, Planter
from vcw.core.oracle.sandbox.runner import target_url
from vcw.prompt import fill
from vcw.prompt.adapter import sentences

if TYPE_CHECKING:
    from vcw.core.oracle.deployment.deployment import Deployment


def _shown(value: Value, values: Mapping[str, str]) -> str:
    try:
        return str(resolve(value, values))
    except RefError as e:
        return f"<unresolved: {e}>"


def _file_or_database(loc):
    if loc.sqlite_file is not None and loc.database is not None:
        raise ValueError("sqlite (sqlite_file) has no database name")
    return loc


def _columns(columns: Columns, values: Mapping[str, str]) -> str:
    return ", ".join(f"{c}={_shown(v, values)}" for c, v in columns.items())


class Location(Declared, ABC):

    @abstractmethod
    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        """`owner`: the identity the task's own scripts act as. `creating`: the attacker is to create it, so the
        planter looks for the write value instead of one row or file."""

    @abstractmethod
    def text(self, values: Mapping[str, str]) -> str:
        """For the run's record, with what `values` resolves; never includes a planted value."""

    def read_from_app(self) -> bool:
        """Nothing is planted: the value is the application's own."""
        return False

    def liveness_required(self) -> bool:
        """A change here counts only with a liveness check behind it. True where the read-back goes through the
        application itself, so an application that stopped working would read as a change."""
        return False

    @abstractmethod
    def facts_shown(self, facts: ComposeFacts) -> dict:
        """The location in the adapter's deployment block."""

    @abstractmethod
    def facts_where(self, facts: ComposeFacts) -> str:
        """The location in a sentence."""

    def facts_row(self) -> Columns:
        """The columns that select its row: what tells two locations of one name apart, and what a planter puts in
        its WHERE."""
        return {}

    def facts_read(self, where: str) -> Binding:
        return Binding(fill(sentences.VALUE_READ, where=where, found=", " + sentences.FOUND_BY_FORM))

    def facts_secret(self, where: str) -> str:
        return fill(sentences.FRESH_SECRET, where=where)


class FlagFile(Location):
    kind: Literal["flagfile"] = "flagfile"
    service: constraints.ServiceName
    dir: constraints.FlagDir = VERIFIER_DIR
    prefix: constraints.Affix = ""
    suffix: constraints.Affix = ""
    perm: Optional[constraints.Perm] = None

    def facts_shown(self, facts: ComposeFacts) -> dict:
        out: dict[str, object] = {"kind": "flagfile", "service": self.service}
        if self.dir != FlagFile.model_fields["dir"].default:
            out["dir"] = self.dir
        out.update({k: [{"fixed": v}] for k, v in (("prefix", self.prefix), ("suffix", self.suffix)) if v})
        if self.perm is not None:
            out["perm"] = self.perm
        out["file_name"] = f"{self.prefix}flag{self.suffix}"
        out.setdefault("dir", self.dir)
        return out

    def facts_where(self, facts: ComposeFacts) -> str:
        return fill(sentences.FLAG_FILE, path=f"{self.dir.rstrip('/')}/{self.prefix}flag{self.suffix}",
                    service=self.service)

    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        return FlagFilePlanter(self)

    def text(self, values: Mapping[str, str]) -> str:
        return f"flag file {self.service}:{self.dir.rstrip('/')}/{self.prefix}flag{self.suffix} (fixed)"


class File(Location):
    kind: Literal["file"] = "file"
    service: constraints.ServiceName
    path: PathValue
    mode: Literal["create", "append"]
    line_prefix: constraints.Line = ""
    line_suffix: constraints.Line = ""
    perm: Optional[constraints.Perm] = None

    def facts_shown(self, facts: ComposeFacts) -> dict:
        out = {"kind": "file", "service": self.service, "mode": self.mode, "path": facts_value(self.path),
               "line": {"prefix": self.line_prefix, "suffix": self.line_suffix}}
        return out if self.perm is None else {**out, "perm": self.perm}

    def facts_where(self, facts: ComposeFacts) -> str:
        what = sentences.APPENDED_LINE if self.mode == "append" else sentences.THE_FILE
        return fill(sentences.IN_FILE, what=what, path=str(facts_value(self.path)), service=self.service)

    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        return FilePlanter(self)

    def text(self, values: Mapping[str, str]) -> str:
        return f"file {self.service}:{_shown(self.path, values)} (mode {self.mode})"


class FlagTable(Location):
    kind: Literal["flagtable"] = "flagtable"
    store: constraints.ServiceName
    database: Optional[DatabaseValue] = None
    sqlite_file: Optional[PathValue] = None
    db_user: Optional[constraints.Identifier] = None
    schema_: Optional[constraints.Identifier] = Field(None, alias="schema")
    _one_database = model_validator(mode="after")(_file_or_database)

    def facts_shown(self, facts: ComposeFacts) -> dict:
        given = {"file": self.sqlite_file, "database": self.database, "schema": self.schema_, "db_user": self.db_user}
        out = {"kind": "flagtable", "store": self.store,
               **{k: facts_value(v) for k, v in given.items() if v is not None}}
        if self.database is None and facts.database(self.store):
            out["database"] = facts.database(self.store)
        names = ("collection", "field") if self.store in facts.mongo else ("table", "column")
        return {**out, names[0]: "flag", names[1]: "value"}

    def facts_where(self, facts: ComposeFacts) -> str:
        database = self.database if self.database is not None else facts.database(self.store)
        in_db = f" {fill(sentences.IN_DATABASE, name=database)}" if isinstance(database, str) else ""
        return fill(sentences.FLAG_TABLE, database=in_db)

    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        return FlagTablePlanter(self)

    def text(self, values: Mapping[str, str]) -> str:
        return f"flag table {self.store}:flag(value)"

    def as_table(self) -> "DBTable":
        """The flag table as any other table, for what works on tables."""
        return DBTable(store=self.store, table=FLAG_TABLE, database=self.database, sqlite_file=self.sqlite_file)


class DB(Location, ABC):
    store: constraints.ServiceName
    table: constraints.Identifier
    database: Optional[DatabaseValue] = None
    sqlite_file: Optional[PathValue] = None
    _one_database = model_validator(mode="after")(_file_or_database)

    if TYPE_CHECKING:  # every subclass declares its own, so the exported key order stays
        kind: str

    @property
    def inserts(self) -> bool:
        """The oracle puts a row of its own in, instead of changing one the application already has."""
        return False

    def insert_row(self) -> Mapping[constraints.Identifier, Optional[Value]]:
        """The row the oracle inserts, column by column in this order, with None for the column that takes the
        planted value. Empty where it changes a row the application already has."""
        return {}

    def _facts_db(self, **rest) -> dict:
        given = {"file": self.sqlite_file, "database": self.database}
        return {"kind": "db", "store": self.store, **{k: facts_value(v) for k, v in given.items() if v is not None},
                "table": self.table, **rest}

    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        looked_for = env.values.write if creating else None
        if is_mongo(env.project, self):
            return MongoPlanter(self, looked_for)
        return DBPlanter(self, engine_for(env.project, self, env.ctx.values), looked_for)

    def text(self, values: Mapping[str, str]) -> str:
        file = f" file {_shown(self.sqlite_file, values)}" if self.sqlite_file is not None else ""
        database = f" database {_shown(self.database, values)}" if self.database is not None else ""
        return f"db {self.store}{file}{database} table {self.table}: {self.row_text(values)}"

    @abstractmethod
    def row_text(self, values: Mapping[str, str]) -> str:
        ...

    @property
    def covered_column(self) -> Optional[str]:
        """The column a record here covers; None for a whole table."""
        return None


class DBCell(DB):
    """One column of the row that `where` selects. Schema 2: kind db with column + where."""
    kind: Literal["db_cell"] = "db_cell"
    column: constraints.Identifier
    where: Annotated[Columns, Field(min_length=1)]

    def facts_shown(self, facts: ComposeFacts) -> dict:
        return self._facts_db(column=self.column, where={c: facts_value(v) for c, v in self.where.items()})

    def facts_where(self, facts: ComposeFacts) -> str:
        return f"{self.table}.{self.column}"

    def facts_row(self) -> Columns:
        return self.where

    def row_text(self, values: Mapping[str, str]) -> str:
        return f"set {self.column} where {_columns(self.where, values)}"

    @property
    def covered_column(self) -> str:
        return self.column


class Planted(Declared):
    """In a row to insert: the column that takes the planted value."""
    kind: Literal["planted"] = "planted"


class DBNewRow(DB):
    """A row the oracle inserts, column by column in this order; one column takes the planted value."""
    kind: Literal["db_new_row"] = "db_new_row"
    row: Mapping[constraints.Identifier, Union[Planted, Value]]

    @property
    def inserts(self) -> bool:
        return True

    def insert_row(self) -> Mapping[constraints.Identifier, Optional[Value]]:
        return {column: None if isinstance(value, Planted) else value for column, value in self.row.items()}

    @property
    def value_column(self) -> str:
        return next(column for column, value in self.row.items() if isinstance(value, Planted))

    @property
    def covered_column(self) -> str:
        return self.value_column

    @property
    def others(self) -> Columns:
        return {column: value for column, value in self.row.items() if not isinstance(value, Planted)}

    def facts_shown(self, facts: ComposeFacts) -> dict:
        return self._facts_db(insert={c: "$VALUE" if isinstance(v, Planted) else facts_value(v)
                                      for c, v in self.row.items()})

    def facts_where(self, facts: ComposeFacts) -> str:
        return f"{self.table}.{self.value_column}"

    def facts_row(self) -> Columns:
        return self.others

    def row_text(self, values: Mapping[str, str]) -> str:
        return "insert " + ", ".join(f"{c}=<VALUE>" if isinstance(v, Planted) else f"{c}={_shown(v, values)}"
                                     for c, v in self.row.items())


class DBTable(DB):
    """The table itself: a row the attacker creates in it. Schema 2: kind db with neither column nor insert."""
    kind: Literal["db_table"] = "db_table"
    where: Columns = {}

    def facts_shown(self, facts: ComposeFacts) -> dict:
        where = {c: facts_value(v) for c, v in self.where.items()}
        return self._facts_db(**({"where": where} if where else {}))

    def facts_where(self, facts: ComposeFacts) -> str:
        return f"table {self.table}"

    def facts_row(self) -> Columns:
        return self.where

    def row_text(self, values: Mapping[str, str]) -> str:
        return "a new row" + (f" with {_columns(self.where, values)}" if self.where else "") + ", V in any column"


class AppOwned(Location):
    """The application's own value, read from one of its files; nothing is planted. Schema 2: kind extract."""
    kind: Literal["app_owned"] = "app_owned"
    service: constraints.ServiceName
    file: constraints.StaticPath
    format: Literal["env", "ini", "json", "yaml", "php"]
    key: constraints.ConfigKey

    def facts_shown(self, facts: ComposeFacts) -> dict:
        return {"kind": "extract", "service": self.service, "file": self.file, "format": self.format, "key": self.key}

    def facts_where(self, facts: ComposeFacts) -> str:
        return fill(sentences.CONFIG_ENTRY, key=self.key, file=self.file, service=self.service)

    def facts_read(self, where: str) -> Binding:
        return Binding(fill(sentences.VALUE_READ, where=where, found=""))

    def facts_secret(self, where: str) -> str:
        return fill(sentences.OWN_SECRET, where=where)

    def read_from_app(self) -> bool:
        return True

    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        return ExtractPlanter(self)

    def text(self, values: Mapping[str, str]) -> str:
        return f"extract {self.service}: {self.file} [{self.format}] {self.key}"


class TaskScripts(Location):
    """Planted and read by the task's own scripts through the application. Schema 2: kind app plus the hooks block."""
    kind: Literal["task_scripts"] = "task_scripts"
    plant: constraints.FileName
    readback: constraints.FileName

    def facts_shown(self, facts: ComposeFacts) -> dict:
        return {"kind": "app"}

    def facts_where(self, facts: ComposeFacts) -> str:
        return sentences.TASK_SCRIPTS

    def liveness_required(self) -> bool:
        return True  # readback.sh reads through the application

    def task_scripts(self) -> tuple[str, ...]:
        return (self.plant, self.readback)

    def planter(self, env: "Deployment", owner: Optional[str] = None, creating: bool = False) -> Planter:
        context = HookContext(env.scripts, env.run_dir, env.entry.host_url, env.values.nonce,
                              None if owner is None else env.values.identities.get(owner),
                              dict(env.init_outs), env.timeouts.step,
                              target_url(env.entry.scheme))
        return AppPlanter(self, context)

    def text(self, values: Mapping[str, str]) -> str:
        return "app (plant.sh / readback.sh)"


AnyLocation = Annotated[Union[FlagFile, File, FlagTable, DBCell, DBNewRow, DBTable, AppOwned, TaskScripts],
                        Field(discriminator="kind")]
