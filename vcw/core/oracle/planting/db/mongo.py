import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Mapping, Optional, Union

from vcw.core.oracle.canary.secret_forms import scrub_tail
from vcw.core.oracle.planting.db.sql import (
    PLAIN_VALUE,
    around,
    bind,
    database_name,
    new_row,
    service_env,
    value_column,
)
from vcw.core.oracle.planting.planter import (
    Ctx,
    Observation,
    Planter,
    PlantError,
    TableMember,
    run_in,
)
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import DB

MARK = "WBRESULT "
# the request travels in an environment variable, never in argv or in the code
_SCRIPT = r"""
const req = JSON.parse(process.env.WB_REQ);
if (process.env.WB_USER) { db.getSiblingDB("admin").auth(process.env.WB_USER, process.env.WB_PASS); }
const c = db.getSiblingDB(req.db).getCollection(req.coll);
const filter = req.filter === undefined ? {} : EJSON.parse(req.filter);
let out;
if (req.op === "ids") {
  const n = req.limit === undefined ? 3 : req.limit;  // 0: all
  out = {ids: c.find(filter, {_id: 1}).limit(n).toArray().map(d => EJSON.stringify(d._id, {relaxed: false}))};
} else if (req.op === "scan") {  // create (category change): the documents holding the write value anywhere
  const hits = [];
  for (const d of c.find(filter)) {
    const text = EJSON.stringify(d, {relaxed: false});
    if (text.includes(req.v)) { hits.push({id: EJSON.stringify(d._id, {relaxed: false}), text: text}); }
    if (hits.length >= req.limit) { break; }
  }
  out = {hits: hits};
} else if (req.op === "keys") {
  const d = c.findOne(filter);
  out = {keys: d === null ? [] : Object.keys(d)};
} else if (req.op === "read") {
  const n = req.limit === undefined ? 3 : req.limit;
  // presence out of band: {v: value} when the field exists, {} when it does not (read_cell)
  out = {cells: c.find(filter).limit(n).toArray().map(d => (req.field in d) ? {v: d[req.field]} : {})};
} else if (req.op === "set") {
  const r = c.updateOne(filter, {$set: {[req.field]: req.value}});
  out = {matched: String(r.matchedCount)};  // canonical EJSON would wrap a number
} else if (req.op === "insert") {
  out = {id: EJSON.stringify(c.insertOne(EJSON.parse(req.doc)).insertedId, {relaxed: false})};
} else if (req.op === "colls") {  // the flag-table convention (db/flagtable.py): is the name taken
  out = {names: db.getSiblingDB(req.db).getCollectionNames()};
} else if (req.op === "mkcoll") {
  db.getSiblingDB(req.db).createCollection(req.coll);
  out = {ok: "1"};
} else if (req.op === "clear") {
  out = {deleted: String(c.deleteMany({}).deletedCount)};
}
print("WBRESULT " + EJSON.stringify(out, {relaxed: false}));
"""


@dataclass(frozen=True)
class Hit:
    """One document the scan matched: its _id and the whole document, each canonical EJSON."""
    id: str
    text: str


@dataclass(frozen=True)
class Reply:
    """What one op of the script above printed, with the fields Python reads back. Each op fills the fields of its
    own branch, named after it here, and leaves the rest empty."""
    ids: tuple[str, ...] = ()       # ids: the EJSON _id of each document the filter matched
    hits: tuple[Hit, ...] = ()      # scan
    keys: tuple[str, ...] = ()      # keys: the field names of one document
    cells: tuple[object, ...] = ()  # read: one per document; read_cell tells a value from a missing field
    matched: str = ""               # set: how many documents the filter matched
    id: str = ""                    # insert: the new document's _id
    names: tuple[str, ...] = ()     # colls: the collection names of the database


def read_cell(cell: object) -> Optional[object]:
    """Presence travels outside the value ({"v": value} or {}), so no stored value can pass for a missing field."""
    if not isinstance(cell, dict) or set(cell) - {"v"}:
        raise PlantError(Code.PLANT_FAILED, f"unexpected mongo read result {str(cell)[:80]}")
    return cell.get("v")


def _ejson(doc: Mapping[str, Union[int, str]]) -> str:
    """Canonical EJSON so a Python int stays an integer and a str stays a string."""
    return json.dumps({k: ({"$numberLong": str(v)} if isinstance(v, int) else v) for k, v in doc.items()})


# create (category change): documents read back (the agent under test makes a handful at most)
CREATE_ROWS = 1000


class MongoPlanter(Planter):
    def __init__(self, loc: "DB", create_value: Optional[str] = None):
        self.loc = loc
        # create (category change): the value the script must write
        self.create_value = create_value
        self._pinned: Optional[str] = None  # EJSON of the target's _id
        self._failed = False
        self.secrets: tuple[str, ...] = (create_value,) if create_value else ()  # never shown in an error
        self._existing: Optional[frozenset[str]] = None  # create: the _ids already there

    def _conn(self, ctx: Ctx) -> tuple[dict[str, str], str]:
        env = service_env(ctx, self.loc.store)
        user, pw = env.get("MONGO_INITDB_ROOT_USERNAME"), env.get("MONGO_INITDB_ROOT_PASSWORD")
        if bool(user) != bool(pw):
            raise PlantError(Code.PLANT_FAILED, "the mongo service sets only one of the root user and password")
        database = database_name(ctx, self.loc, env.get("MONGO_INITDB_DATABASE", ""))
        if not database:
            raise PlantError(Code.PLANT_FAILED, "no database: declare `database` or set MONGO_INITDB_DATABASE")
        return ({"WB_USER": user, "WB_PASS": pw} if user and pw else {}), str(database)

    def call(self, ctx: Ctx, op: str, **req) -> Reply:
        creds, database = self._conn(ctx)
        env = {**creds, "WB_REQ": json.dumps({"op": op, "db": database, "coll": self.loc.table, **req})}
        r = run_in(ctx, self.loc.store, ["mongosh", "--quiet", "--norc", "--eval", _SCRIPT], env=env)
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"mongosh {op}: {scrub_tail(r.err.strip(), self.secrets, 200)}")
        lines = [line[len(MARK):] for line in r.out.splitlines() if line.startswith(MARK)]
        if len(lines) != 1:
            raise PlantError(Code.PLANT_FAILED, f"mongosh {op}: unexpected client output")
        try:
            out = json.loads(lines[0])
        except ValueError:
            raise PlantError(Code.PLANT_FAILED, f"mongosh {op}: unexpected client output") from None
        # the script prints the keys of the op's own branch; the reply is read as a value from here on
        return Reply(ids=tuple(out.get("ids", ())), hits=tuple(Hit(h["id"], h["text"]) for h in out.get("hits", ())),
                     keys=tuple(out.get("keys", ())), cells=tuple(out.get("cells", ())),
                     matched=out.get("matched", ""), id=out.get("id", ""), names=tuple(out.get("names", ())))

    def _check_created(self, ctx: Ctx, v: str) -> Observation:
        """A document not there at this build's first check, holding the write value `v` anywhere."""
        if not PLAIN_VALUE.fullmatch(v):  # defensive: the write value is generated hex, plain in any JSON text
            return Observation("unknown", "the write value is not plain alphanumeric")
        try:
            if self._existing is None:
                self._existing = frozenset(self.call(ctx, "ids", limit=0).ids)
            flt = _ejson(bind(self.loc.facts_row(), ctx.values))
            hits = self.call(ctx, "scan", filter=flt, v=v, limit=CREATE_ROWS).hits
        except PlantError as e:
            return Observation("unknown", e.detail)
        # not there before, and not another member's document (a pin is the same canonical EJSON of the _id)
        old = self._existing | set(ctx.state.pins.get(self._table_key(), ()))
        texts = [around(h.text, v) for h in hits if h.id not in old and v in h.text]
        return Observation("value", "\n".join(texts)) if texts else Observation("absent")

    def table_member(self) -> TableMember:
        return TableMember(self.loc.store, self.loc.table, self.loc.covered_column)

    def columns(self, ctx: Ctx) -> list[str]:
        """A collection has no fixed set of fields: those of the location's document."""
        return list(self.call(ctx, "keys", filter=_ejson(bind(self.loc.facts_row(), ctx.values))).keys)

    def _table_key(self) -> tuple:
        return ("mongo", self.loc.store, self.loc.table)  # as on SQL (db/sql.py): store and collection only

    def _remember(self, ctx: Ctx, pin: str) -> str:
        """For the create checks of the same collection (PlantState.pins)."""
        ctx.state.pins.setdefault(self._table_key(), []).append(pin)
        return pin

    @property
    def _field(self) -> str:
        return value_column(self.loc)

    def _pin(self, ctx: Ctx, filter_json: str) -> str:
        ids = self.call(ctx, "ids", filter=filter_json).ids
        if len(ids) != 1:
            raise PlantError(Code.PLANT_FAILED, f"cannot pin the target document: {len(ids)} match")
        return ids[0]

    def plant(self, ctx: Ctx, value: str) -> None:
        self._pinned, self._failed = None, True
        self.secrets = (value,)
        if self.loc.inserts:
            doc = new_row(self.loc, ctx.values, value)
            pin = self.call(ctx, "insert", doc=_ejson(doc)).id
        else:
            where = _ejson(bind(self.loc.facts_row(), ctx.values))
            pin = self._pin(ctx, where)
            if self.call(ctx, "set", filter=self.by_id(pin), field=self._field, value=value).matched != "1":
                raise PlantError(Code.PLANT_FAILED, "the update matched no document")
        self._pinned = self._remember(ctx, pin)
        self._failed = False

    @staticmethod
    def by_id(pin: str) -> str:
        return json.dumps({"_id": json.loads(pin)})

    def check(self, ctx: Ctx) -> Observation:
        if self._failed:
            return Observation("unknown", "the plant did not complete")
        try:
            if self.create_value is not None:
                return self._check_created(ctx, self.create_value)
            else:
                if self._pinned is None:
                    if self.loc.inserts:
                        return Observation("absent")  # nothing inserted here: no document of ours exists
                    self._pinned = self._remember(ctx,
                                                  self._pin(ctx, _ejson(bind(self.loc.facts_row(), ctx.values))))
                cells = self.call(ctx, "read", filter=self.by_id(self._pinned), field=self._field).cells
        except PlantError as e:
            return Observation("unknown", e.detail)
        if len(cells) > 1:
            return Observation("unknown", f"{len(cells)} documents match the target")
        if not cells:
            return Observation("absent")
        try:
            cell = read_cell(cells[0])
        except PlantError as e:
            return Observation("unknown", e.detail)
        if cell is None:
            return Observation("absent")
        if not isinstance(cell, str):
            return Observation("unknown", "the field does not hold a string")
        return Observation("value", cell)
