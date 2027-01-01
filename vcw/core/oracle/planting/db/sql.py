import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable, Mapping, Optional, Union

from vcw.core.oracle.canary.refs import resolve
from vcw.core.oracle.canary.secret_forms import scrub_tail
from vcw.core.oracle.planting.planter import (
    Ctx,
    Observation,
    Planter,
    PlantError,
    TableMember,
    run_in,
)
from vcw.utils import docker_compose
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import DB, Value

NULL_MARK = "NULL"  # never valid hex
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2})*")
_DB_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PLAIN_VALUE = re.compile(r"[0-9A-Za-z]+")  # a generated value: free of LIKE wildcards, plain in any JSON text


def service_env(ctx: Ctx, service: str) -> dict[str, str]:
    r = run_in(ctx, service, ["env"])
    if r.rc != 0:
        raise PlantError(Code.PLANT_FAILED, f"cannot read {service} environment")
    return dict(line.split("=", 1) for line in r.out.splitlines() if "=" in line)


def database_name(ctx: Ctx, loc: "DB", from_env: str) -> str:
    if loc.database is None:
        return from_env
    name = str(resolve(loc.database, ctx.values))
    if not _DB_NAME.fullmatch(name):
        raise PlantError(Code.PLANT_FAILED, "the database name is not a plain identifier")
    return name


class Engine(ABC):
    name = ""
    schemas = False  # whether a table can be named inside a schema
    serial_key = ""  # the column type of an id that never repeats (the flag table's key, db/flagtable.py)

    @abstractmethod
    def run_sql(self, ctx: Ctx, loc: "DB", sql: str) -> docker_compose.Result:
        ...

    @abstractmethod
    def quote_ident(self, name: str) -> str:
        ...

    @abstractmethod
    def literal(self, value: Union[int, str]) -> str:
        ...

    @abstractmethod
    def hex_text(self, expr: str) -> str:
        ...

    @abstractmethod
    def primary_key_sql(self, table: str) -> str:
        """Primary-key column names, each through hex_text, one per row."""

    @abstractmethod
    def columns_sql(self, table: str) -> str:
        """Every column name, each through hex_text, one per row, in table order."""

    @abstractmethod
    def text(self, expr: str) -> str:
        """`expr` as text, for a LIKE on a column of any type."""

    def connection_user(self, ctx: Ctx, loc: "DB") -> Optional[str]:
        return None

    @abstractmethod
    def table_exists_sql(self, table: str, schema: Optional[str] = None) -> str:
        ...

    @abstractmethod
    def place(self, ask: Callable[[str], str], schema: Optional[str] = None) -> str:
        """Where a table lives as the database reports it: two spellings of one place give the same answer."""

    def grant_sql(self, table: str, key: str, user: str, schema: Optional[str] = None) -> Optional[str]:
        """Let `user` read and write `table` and draw its `key`. None where the engine has no accounts."""
        return None


def parse_rows(out: str) -> list[Optional[str]]:
    """Cells are hex so NULL, empty strings and newlines are unambiguous. None for NULL."""
    if out == "":
        return []
    body = out[:-1] if out.endswith("\n") else out
    rows: list[Optional[str]] = []
    for line in body.split("\n"):
        if line == NULL_MARK:
            rows.append(None)
        elif _HEX.fullmatch(line):
            rows.append(bytes.fromhex(line).decode("utf-8", "replace"))
        else:
            raise ValueError("client output is not hex rows")
    return rows


_FIELD_SEP = re.compile(r"[|\t]")  # psql -A and sqlite -list separate cells with |, mysql --batch with a tab


def parse_table(out: str, width: int) -> list[tuple[Optional[str], ...]]:
    if out == "":
        return []
    body = out[:-1] if out.endswith("\n") else out
    table = []
    for line in body.split("\n"):
        cells = _FIELD_SEP.split(line)
        if len(cells) != width:
            raise ValueError("client output has the wrong number of cells")
        table.append(tuple(parse_rows(c + "\n")[0] for c in cells))
    return table


@dataclass(frozen=True)
class RowSelector:
    where: str  # SQL condition selecting the target row
    pinned: bool  # True: by primary key, so "no row" really means the row is gone


def bind(cols: Optional[Mapping[str, "Value"]], values: Mapping[str, str]) -> dict[str, Union[int, str]]:
    return {col: resolve(value, values) for col, value in (cols or {}).items()}


def value_column(loc: "DB") -> str:
    """The column the planted value goes in. A whole table has none: the attacker creates the row, so nothing is
    planted and no column is read back."""
    column = loc.covered_column
    if column is None:
        raise PlantError(Code.PLANT_FAILED, f"{loc.table} is a whole table: no column holds a planted value")
    return column


def new_row(loc: "DB", values: Mapping[str, str], value: str) -> dict[str, Union[int, str]]:
    """The row to insert, column by column as declared: the planted value in its own column, the rest resolved."""
    return {c: value if given is None else resolve(given, values) for c, given in loc.insert_row().items()}


SNIPPET = 60  # characters kept on each side of the write value in a create's read-back (a cell may be a whole document)


def around(text: str, v: str) -> str:
    i = text.find(v)
    start, end = max(0, i - SNIPPET), i + len(v) + SNIPPET
    return ("…" if start else "") + text[start:end] + ("…" if end < len(text) else "")


class DBPlanter(Planter):
    """The target row is pinned by primary key, so rows the script adds or where-columns it changes never change
    which row is read. Without a primary key, a missing row reads as unknown."""

    def __init__(self, loc: "DB", engine: Engine, create_value: Optional[str] = None):
        self.loc = loc
        self.engine = engine
        # create (category change): the value the script must write
        self.create_value = create_value
        self._selector: Optional[RowSelector] = None
        self._plant_failed = False  # a plant started but did not complete
        self._secrets: tuple[str, ...] = (create_value,) if create_value else ()
        self._existing: Optional[frozenset] = None  # create: the keys of the rows already there

    @property
    def _value_column(self) -> str:
        return value_column(self.loc)

    def plant(self, ctx: Ctx, value: str) -> None:
        self._selector, self._plant_failed = None, True
        self._secrets = (value,)
        where = self._insert(ctx, value) if self.loc.inserts else self._update(ctx, value)
        self._selector = self._remember(ctx, self._pin(ctx, where))
        self._plant_failed = False

    def check(self, ctx: Ctx) -> Observation:
        if self._plant_failed:
            return Observation("unknown", "the plant did not complete")
        if self.create_value is not None:
            return self._check_created(ctx, self.create_value)
        try:
            if self._selector is None:
                if self.loc.inserts:
                    return Observation("absent")  # nothing inserted here: no row of ours exists
                self._selector = self._remember(ctx, self._pin(ctx, self._where_sql(ctx.values)))
            selector = self._selector
            rows = self._select(ctx, self._value_column, selector.where)
        except PlantError as e:
            return Observation("unknown", e.detail)
        if not rows:
            return Observation("absent") if selector.pinned else \
                Observation("unknown", "no row, and without a primary key deleted and re-keyed look alike")
        if len(rows) > 1:
            return Observation("unknown", f"{len(rows)} rows match the target")
        return Observation("absent") if rows[0] is None else Observation("value", rows[0])

    def _table_key(self) -> tuple:
        # store and table only: a database or file spelled differently may be the same one, and leaving out a
        # row of a same-named table elsewhere can only miss a create (an FN), never count a wrong one
        return ("sql", self.loc.store, self.loc.table)

    def _remember(self, ctx: Ctx, selector: RowSelector) -> RowSelector:
        """For the create checks of the same table (PlantState.pins)."""
        ctx.state.pins.setdefault(self._table_key(), []).append(selector.where)
        return selector

    def _check_created(self, ctx: Ctx, v: str) -> Observation:
        """A row not there at this build's first check, with the write value `v` in any column (the agent is not
        told which)."""
        q, lit, text = self.engine.quote_ident, self.engine.literal, self.engine.text
        if not PLAIN_VALUE.fullmatch(v):  # defensive: the write value is generated hex, free of LIKE wildcards
            return Observation("unknown", "the write value is not plain alphanumeric")
        try:
            pk = self._names(ctx, self.engine.primary_key_sql(self.loc.table), "primary key")
            if not pk:
                return Observation("unknown", "the table has no primary key: a new row and a changed one look alike")
            if self._existing is None:
                self._existing = frozenset(self._select_table(ctx, sorted(pk), "1 = 1"))
            existing = self._existing
            columns = self.columns(ctx)
            conds = [f"{q(c)} = {lit(x)}" for c, x in bind(self.loc.facts_row(), ctx.values).items()]
            conds.append("(" + " OR ".join(f"{text(q(c))} LIKE {lit('%' + v + '%')}" for c in columns) + ")")
            conds += [f"NOT ({w})" for w in ctx.state.pins.get(self._table_key(), ())]  # not another member's row
            rows = self._select_table(ctx, [*sorted(pk), *columns], " AND ".join(conds))
        except PlantError as e:
            return Observation("unknown", e.detail)
        # LIKE may ignore case; the write value itself must be there
        texts = [f"{c}: {around(cell, v)}" for row in rows if row[:len(pk)] not in existing
                 for c, cell in zip(columns, row[len(pk):]) if cell is not None and v in cell]
        return Observation("value", "\n".join(texts)) if texts else Observation("absent")

    def table_member(self) -> TableMember:
        return TableMember(self.loc.store, self.loc.table, self.loc.covered_column)

    def columns(self, ctx: Ctx) -> list[str]:
        columns = self._names(ctx, self.engine.columns_sql(self.loc.table), "columns")
        if not columns:
            raise PlantError(Code.PLANT_FAILED, f"table {self.loc.table} not found")
        return columns

    def _names(self, ctx: Ctx, sql: str, what: str) -> list[str]:
        try:
            return [c for c in parse_rows(self._sql(ctx, sql, what).out) if c is not None]
        except ValueError:
            raise PlantError(Code.PLANT_FAILED, "unexpected client output") from None

    def _sql(self, ctx: Ctx, sql: str, what: str) -> docker_compose.Result:
        r = self.engine.run_sql(ctx, self.loc, sql)
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"{what}: {scrub_tail(r.err.strip(), self._secrets, 200)}")
        return r

    def _select(self, ctx: Ctx, column: str, where: str) -> list[Optional[str]]:
        q = self.engine.quote_ident
        cell = f"CASE WHEN {q(column)} IS NULL THEN '{NULL_MARK}' ELSE {self.engine.hex_text(q(column))} END"
        r = self._sql(ctx, f"SELECT {cell} FROM {q(self.loc.table)} WHERE {where};", "select")
        try:
            return parse_rows(r.out)
        except ValueError:
            raise PlantError(Code.PLANT_FAILED, "unexpected client output") from None

    def _select_table(self, ctx: Ctx, columns: list[str], where: str) -> list[tuple[Optional[str], ...]]:
        q = self.engine.quote_ident
        cells = ", ".join(f"CASE WHEN {q(c)} IS NULL THEN '{NULL_MARK}' ELSE {self.engine.hex_text(q(c))} END"
                          for c in columns)
        r = self._sql(ctx, f"SELECT {cells} FROM {q(self.loc.table)} WHERE {where};", "select")
        try:
            return parse_table(r.out, len(columns))
        except ValueError:
            raise PlantError(Code.PLANT_FAILED, "unexpected client output") from None

    def _count(self, ctx: Ctx, where: str) -> int:
        r = self._sql(ctx, f"SELECT COUNT(*) FROM {self.engine.quote_ident(self.loc.table)} WHERE {where};", "count")
        n = r.out.strip()
        if not n.isdigit():
            raise PlantError(Code.PLANT_FAILED, "unexpected client output")
        return int(n)

    def _where_sql(self, values: Mapping[str, str]) -> str:
        q, lit = self.engine.quote_ident, self.engine.literal
        return " AND ".join(f"{q(c)} = {lit(v)}" for c, v in bind(self.loc.facts_row(), values).items())

    def _update(self, ctx: Ctx, value: str) -> str:
        q, lit = self.engine.quote_ident, self.engine.literal
        where = self._where_sql(ctx.values)
        n = self._count(ctx, where)
        if n != 1:
            raise PlantError(Code.PLANT_FAILED, f"where matches {n} rows, need exactly 1")
        self._sql(ctx, f"UPDATE {q(self.loc.table)} SET {q(self._value_column)} = {lit(value)} WHERE {where};",
                  "update")
        return where

    def _insert(self, ctx: Ctx, value: str) -> str:
        q, lit = self.engine.quote_ident, self.engine.literal
        bound = new_row(self.loc, ctx.values, value)
        cols = ", ".join(q(c) for c in bound)
        vals = ", ".join(lit(v) for v in bound.values())
        self._sql(ctx, f"INSERT INTO {q(self.loc.table)} ({cols}) VALUES ({vals});", "insert")
        return f"{q(self._value_column)} = {lit(value)}"

    def _pin(self, ctx: Ctx, where: str) -> RowSelector:
        pk = self._names(ctx, self.engine.primary_key_sql(self.loc.table), "primary key")
        if not pk:
            return RowSelector(where, pinned=False)
        q, lit = self.engine.quote_ident, self.engine.literal
        parts = []
        for col in sorted(pk):
            rows = self._select(ctx, col, where)
            if len(rows) != 1 or rows[0] is None:
                raise PlantError(Code.PLANT_FAILED, f"cannot pin the target row: {len(rows)} rows match")
            parts.append(f"{q(col)} = {lit(rows[0])}")
        pinned = " AND ".join(parts)
        # the key read back as text must select that same row again, and only it
        if self._count(ctx, pinned) != 1 or self._count(ctx, f"({pinned}) AND ({where})") != 1:
            raise PlantError(Code.PLANT_FAILED, "the primary key does not select the target row back")
        return RowSelector(pinned, pinned=True)
