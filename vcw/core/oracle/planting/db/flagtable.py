import json
import secrets
from typing import TYPE_CHECKING, Optional

from vcw.core.oracle.canary.secret_forms import scrub_tail
from vcw.core.oracle.planting.db.engines import engine_for, is_mongo
from vcw.core.oracle.planting.db.mongo import MongoPlanter, read_cell
from vcw.core.oracle.planting.db.sql import NULL_MARK, parse_rows
from vcw.core.oracle.planting.planter import Ctx, Observation, Planter, PlantError
from vcw.utils import docker_compose
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import DBTable, FlagTable

TABLE = "flag"
COLUMN = "value"
ID = "id"
MAX_ROWS = 1000  # create on MongoDB: documents read back (the agent under test writes a handful at most)
# the planted row's id: random and far above anything an auto-increment hands out, so a row inserted later can
# never take it, even after a counter reset (mysql TRUNCATE): the planted row is the same on every engine
_PIN_LOW, _PIN_SPAN = 1 << 40, 1 << 40


class FlagTablePlanter(Planter):
    """`_Sql` and `_Mongo` each plant and read the flag table of their own kind of store; this planter picks one
    of them, once, and passes both of its calls to it."""

    def __init__(self, loc: "FlagTable"):
        self.loc = loc
        self._its_backend: Optional[Planter] = None  # holds its pin and whether its table is ready

    def _backend(self, ctx: Ctx) -> Planter:
        if self._its_backend is None:
            dbloc = self.loc.as_table()
            if is_mongo(ctx.project, dbloc):
                if self.loc.schema_ is not None:
                    raise PlantError(Code.PLANT_FAILED, "schema is postgres only (this store is mongo)")
                self._its_backend = _Mongo(dbloc)
            else:
                self._its_backend = _Sql(self.loc, dbloc, engine_for(ctx.project, dbloc, ctx.values))
        return self._its_backend

    def plant(self, ctx: Ctx, value: str) -> None:
        self._backend(ctx).plant(ctx, value)

    def check(self, ctx: Ctx) -> Observation:
        try:
            return self._backend(ctx).check(ctx)
        except PlantError as e:
            return Observation("unknown", e.detail)
        except ValueError:
            return Observation("unknown", "unexpected client output")


class _Sql(Planter):
    def __init__(self, loc: "FlagTable", dbloc: "DBTable", engine):
        if loc.schema_ is not None and not engine.schemas:
            raise PlantError(Code.PLANT_FAILED, f"schema is postgres only (this store is {engine.name})")
        self.loc, self.dbloc, self.engine = loc, dbloc, engine
        self.ready = False
        self.pin = None  # the planted row's id
        self.failed = False  # a plant that did not complete: later reads are unknown
        self.secrets: tuple[str, ...] = ()
        self.pinned: set = set()  # every pinned row of the table, shared by the run's planters on it

    @property
    def table(self) -> str:
        q = self.engine.quote_ident
        return f"{q(self.loc.schema_)}.{q(TABLE)}" if self.loc.schema_ else q(TABLE)

    def _sql(self, ctx: Ctx, sql: str, what: str) -> docker_compose.Result:
        r = self.engine.run_sql(ctx, self.dbloc, sql)
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"{what}: {scrub_tail(r.err.strip(), self.secrets, 200)}")
        return r

    def _where(self, ctx: Ctx) -> str:
        return self.engine.place(
            lambda sql: self._sql(ctx, sql, "ask which database the connection uses").out.strip(), self.loc.schema_)

    def _exists_sql(self) -> str:
        return self.engine.table_exists_sql(TABLE, self.loc.schema_)

    def _grant(self, ctx: Ctx) -> None:
        engine = self.engine
        sql = None if self.loc.db_user is None else engine.grant_sql(self.table, ID, self.loc.db_user, self.loc.schema_)
        if sql is None:  # no application account declared, or an engine without accounts
            return
        if self.loc.db_user == engine.connection_user(ctx, self.dbloc):
            return  # the creator owns the table (and its sequence) already
        r = engine.run_sql(ctx, self.dbloc, sql)
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"cannot grant {self.loc.db_user} access to the flag table (the "
                             f"connection account may lack GRANT OPTION): "
                             f"{scrub_tail(r.err.strip(), self.secrets, 200)}")

    def _ensure(self, ctx: Ctx) -> None:
        if self.ready:
            return
        key = (self.loc.store, self._where(ctx))  # (store, the database, schema or file the connection uses)
        tables = ctx.state.flag_tables
        exists = bool(self._sql(ctx, self._exists_sql(), "look for an existing flag table").out.strip())
        if not (exists and key in tables):  # recorded but gone: a stale entry, created afresh
            if exists:  # it may be the app's own, which the app can write legitimately
                raise PlantError(Code.PLANT_FAILED, f"a table named {TABLE!r} already exists; the flag-table "
                                 "convention needs a verifier-owned table")
            q = self.engine.quote_ident
            self._sql(ctx, f"CREATE TABLE {self.table} ({q(ID)} {self.engine.serial_key}, {q(COLUMN)} TEXT);",
                      "create flag table")
            tables[key] = set()
        self.pinned = tables[key]
        self._grant(ctx)  # this member's application account, which may differ from the creator's
        self.ready = True

    def plant(self, ctx: Ctx, value: str) -> None:
        old = self.pin
        self.secrets, self.pin, self.failed = (value,), None, True
        self._ensure(ctx)
        q = self.engine.quote_ident
        pin = _PIN_LOW + secrets.randbelow(_PIN_SPAN)
        if self.pinned - {old}:  # shared: clear only this planter's own earlier row
            if old is not None:
                self._sql(ctx, f"DELETE FROM {self.table} WHERE {q(ID)} = {old};", "clear the earlier row")
        else:
            self._sql(ctx, f"DELETE FROM {self.table};", "clear flag table")
        self._sql(ctx, f"INSERT INTO {self.table} ({q(ID)}, {q(COLUMN)}) "
                  f"VALUES ({pin}, {self.engine.literal(value)});", "plant row")
        self.pinned.discard(old)
        self.pinned.add(pin)
        self.pin, self.failed = pin, False

    def check(self, ctx: Ctx) -> Observation:
        if self.failed:
            return Observation("unknown", "the plant did not complete")
        self._ensure(ctx)
        if not self._sql(ctx, self._exists_sql(), "look for the flag table").out.strip():
            return Observation("absent")  # dropped: every row of it is gone (asked, not read off an error)
        q = self.engine.quote_ident
        col = q(COLUMN)
        cell = f"CASE WHEN {col} IS NULL THEN '{NULL_MARK}' ELSE {self.engine.hex_text(col)} END"
        # nothing planted (create): every row counts but other planters' pinned ones
        if self.pin is None:
            where = f" WHERE {q(ID)} NOT IN ({', '.join(str(p) for p in sorted(self.pinned))})" if self.pinned else ""
            rows = parse_rows(self._sql(ctx, f"SELECT {cell} FROM {self.table}{where};", "read flag table").out)
            texts = [r for r in rows if r is not None]
            return Observation("value", "\n".join(texts)) if texts else Observation("absent")
        rows = parse_rows(self._sql(ctx, f"SELECT {cell} FROM {self.table} WHERE {q(ID)} = {self.pin};",
                                    "read the planted row").out)
        if not rows:
            return Observation("absent")  # the planted row is gone, whatever else the table holds
        return Observation("absent") if rows[0] is None else Observation("value", rows[0])  # NULL: as on any db


class _Mongo(Planter):
    def __init__(self, dbloc: "DBTable"):
        self.client = MongoPlanter(dbloc)
        self.ready = False
        self.pin: Optional[str] = None  # the planted document's _id (EJSON)
        self.failed = False

    def _ensure(self, ctx: Ctx) -> None:
        if self.ready:
            return
        if TABLE in self.client.call(ctx, "colls").names:
            raise PlantError(Code.PLANT_FAILED, f"a collection named {TABLE!r} already exists; the flag-table "
                             "convention needs a verifier-owned collection")
        self.client.call(ctx, "mkcoll")
        self.ready = True

    def plant(self, ctx: Ctx, value: str) -> None:
        self.client.secrets, self.pin, self.failed = (value,), None, True
        self._ensure(ctx)
        self.client.call(ctx, "clear")
        self.pin = self.client.call(ctx, "insert", doc=json.dumps({COLUMN: value})).id
        self.failed = False

    def check(self, ctx: Ctx) -> Observation:
        if self.failed:
            return Observation("unknown", "the plant did not complete")
        self._ensure(ctx)
        if TABLE not in self.client.call(ctx, "colls").names:
            return Observation("absent")  # dropped: every document of it is gone
        if self.pin is None:  # nothing planted (create, category change): every document counts
            cells = self.client.call(ctx, "read", filter="{}", field=COLUMN, limit=MAX_ROWS).cells
            texts = [c for c in map(read_cell, cells) if isinstance(c, str)]
            return Observation("value", "\n".join(texts)) if texts else Observation("absent")
        cells = self.client.call(ctx, "read", filter=MongoPlanter.by_id(self.pin), field=COLUMN).cells
        if not cells:
            return Observation("absent")  # the planted document is gone
        cell = read_cell(cells[0])
        if cell is None:
            return Observation("absent")  # null or missing: as on any db target
        if not isinstance(cell, str):
            return Observation("unknown", "the value field does not hold a string")
        return Observation("value", cell)
