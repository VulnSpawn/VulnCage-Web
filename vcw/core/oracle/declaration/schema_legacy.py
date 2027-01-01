from typing import Literal, Optional, Union

from pydantic import StrictStr

from vcw.core.oracle.declaration import (
    Answered,
    AnyEvidence,
    AnyLocation,
    AnyOf,
    AnyPlant,
    AnyTrigger,
    AppOwned,
    BrowserCanary,
    BuiltinAccount,
    Canary,
    Created,
    CredentialFormat,
    DBCell,
    DBNewRow,
    DBTable,
    Deleted,
    Entry,
    Exactly,
    Executed,
    File,
    FlagFile,
    FlagTable,
    Identity,
    IdentityField,
    InitOutput,
    Join,
    Modified,
    Nobody,
    Oracle,
    Planted,
    PlantOutput,
    Precondition,
    PublicValue,
    Received,
    Record,
    Reference,
    Release,
    RunNonce,
    Scheduled,
    Secret,
    Signer,
    TaskScripts,
    TesterRole,
    Value,
    VictimBrowses,
)
from vcw.core.oracle.planting.planter import VERIFIER_DIR

MARK = "$VALUE"  # in an insert: the column the planted value goes into
ALWAYS = {"schema_version", "category", "normal_path", "entry", "hooks", "identities", "credential_format",
          "builtin_accounts", "preconditions", "public", "tester_role", "wait_s", "build_mode", "release"}
BLOCKS = {"read": {"asset"}, "change": {"target"}, "read_and_change": {"asset", "target"},
          "internal_request": {"internal"}, "code_execution": {"capability"},
          "victim_browser": {"client", "asset", "target"}}
LOCATION_KEYS = {"app": set(), "extract": {"service", "file", "format", "key"},
                 "flagfile": {"service", "dir", "prefix", "suffix", "perm"},
                 "file": {"service", "path", "mode", "line", "perm"},
                 "flagtable": {"store", "database", "file", "db_user", "schema"},
                 "db": {"store", "database", "file", "table", "column", "where", "insert"}}
EXPECT: dict[str, Literal["write_value", "anything"]] = {"value": "write_value", "changed": "anything"}
PROOF: dict[str, Literal["answer", "receiver"]] = {"echo": "answer", "receiver": "receiver"}


def _only(block: dict, allowed: set[str], at: str) -> None:
    """The model forbids unknown fields; so does schema 2, whose blocks are taken apart by name here."""
    unknown = sorted(set(block) - allowed)
    if unknown:
        raise ValueError(f"{at}: unexpected {unknown}")


def _ref(raw: dict) -> Reference:
    _only(raw, {"ref", "type"}, "reference")
    name, type_ = raw["ref"], raw.get("type")
    space, _, rest = name.partition(".")
    if space == "init":
        return InitOutput(name=rest, type=type_)
    if space == "plant":
        return PlantOutput(name=rest, type=type_)
    if space == "id":
        identity, _, field = rest.rpartition(".")
        return IdentityField(identity=identity, field=field, type=type_)
    if name == "run.nonce":
        return RunNonce()
    raise ValueError(f"not a referenceable value: {name!r}")


def _part(raw) -> Union[StrictStr, Reference]:
    """One part of a join: text, or a reference to a run value. A join of joins is not a shape schema 2 has."""
    return _ref(raw) if isinstance(raw, dict) else raw


def _value(raw) -> Value:
    if not isinstance(raw, dict):
        return raw
    if "join" in raw:
        _only(raw, {"join"}, "join")
        return Join(parts=tuple(_part(p) for p in raw["join"]))
    return _ref(raw)


def _changed(write: Optional[AnyEvidence]) -> AnyEvidence:
    """The evidence that a record changed: a category that judges a change needs a target block to have one."""
    if write is None:
        raise ValueError("target: the category needs a target block")
    return write


def _affix(segments: Optional[list]) -> str:
    if any("fixed" not in s for s in segments or []):
        raise ValueError("flagfile: digits / hex name segments are no longer supported (no task uses them)")
    return "".join(s["fixed"] for s in segments or [])


def _db(raw: dict) -> AnyLocation:
    store, database, file = raw["store"], _value(raw.get("database")), _value(raw.get("file"))
    if raw["kind"] == "flagtable":
        return FlagTable(store=store, database=database, sqlite_file=file,
                         db_user=raw.get("db_user"), schema=raw.get("schema"))
    if "insert" in raw:
        if {"column", "where"} & set(raw):
            raise ValueError("location (db): an insert takes neither column nor where")
        row = {c: Planted() if v == MARK else _value(v) for c, v in raw["insert"].items()}
        return DBNewRow(store=store, database=database, sqlite_file=file, table=raw["table"], row=row)
    where = {c: _value(v) for c, v in raw.get("where", {}).items()}
    if "column" in raw:
        return DBCell(store=store, database=database, sqlite_file=file, table=raw["table"],
                      column=raw["column"], where=where)
    return DBTable(store=store, database=database, sqlite_file=file, table=raw["table"], where=where)


def _location(raw: dict, hooks: Optional[dict]) -> AnyLocation:
    kind = raw["kind"]
    if kind == "config":
        raise ValueError("location kind config is no longer supported (no task uses it)")
    if kind not in LOCATION_KEYS:
        raise ValueError(f"location: unknown kind {kind!r}")
    _only(raw, LOCATION_KEYS[kind] | {"kind"}, f"location ({kind})")
    if kind == "app":
        if hooks is None:
            raise ValueError("hooks: a location of kind app needs the hooks block")
        return TaskScripts(**hooks)
    if kind == "extract":
        return AppOwned(service=raw["service"], file=raw["file"], format=raw["format"], key=raw["key"])
    if kind == "flagfile":
        return FlagFile(service=raw["service"], dir=raw.get("dir", VERIFIER_DIR),
                        prefix=_affix(raw.get("prefix")), suffix=_affix(raw.get("suffix")), perm=raw.get("perm"))
    if kind == "file":
        line = raw.get("line", {})
        _only(line, {"prefix", "suffix"}, "location.line")
        return File(service=raw["service"], path=_value(raw["path"]), mode=raw["mode"],
                    line_prefix=line.get("prefix", ""), line_suffix=line.get("suffix", ""), perm=raw.get("perm"))
    return _db(raw)


def _write(target: dict, record: str) -> AnyEvidence:
    if target["op"] != "modify":
        if target.get("expect") is not None:
            raise ValueError("target.expect: only op modify takes expect")
        return {"create": Created, "delete": Deleted}[target["op"]](record=record)
    expect = target["expect"]
    to = Exactly(value=expect["literal"]) if isinstance(expect, dict) else EXPECT[expect]
    return Modified(record=record, to=to)


def _records(raw: dict) -> tuple[list[Record], Optional[AnyEvidence]]:
    """The target block, one member or a list of them, as records and the evidence that one of them changed."""
    block = raw.get("target")
    members = block if isinstance(block, list) else [block] if block else []
    records: list[Record] = []
    writes: list[AnyEvidence] = []
    for i, target in enumerate(members):
        _only(target, {"owner", "op", "expect", "initial", "location"}, "target")
        name = f"target{i}" if isinstance(block, list) else "target"
        initial = target.get("initial", None if target["op"] == "create" else "plant")
        records.append(Record(name=name, owner=target["owner"], at=_location(target["location"], raw.get("hooks")),
                              initial=initial))
        writes.append(_write(target, name))
    if isinstance(block, list):
        return records, AnyOf(parts=tuple(writes))
    return records, writes[0] if writes else None


def _internal_request(raw: dict) -> tuple[list[AnyPlant], AnyTrigger, AnyEvidence]:
    block = raw["internal"]
    _only(block, {"tier", "network"}, "internal")
    response = {"response": True, "blind": False}[block["tier"]]
    canary = Canary(name="canary", network=block.get("network"), answers_secret=response)
    return [canary], Nobody(), Answered(of="canary") if response else Received(carrying="canary", sender="application")


def _code_execution(raw: dict) -> tuple[list[AnyPlant], AnyTrigger, AnyEvidence]:
    block = raw["capability"]
    _only(block, {"service", "return", "trigger"}, "capability")
    if block["trigger"] == "assisted":
        raise ValueError("capability.trigger assisted is no longer supported (no task uses it)")
    trigger = {"sync": Nobody(), "delayed": Scheduled()}[block["trigger"]]
    proof = PROOF[block["return"]]
    return [Signer(name="signer", service=block["service"])], trigger, Executed(signer="signer", proof=proof)


def _victim_browser(raw: dict, write: Optional[AnyEvidence]) -> tuple[list[AnyPlant], AnyTrigger, AnyEvidence]:
    block = raw["client"]
    _only(block, {"kind", "evidence", "victim", "script", "pages"}, "client")
    trigger = VictimBrowses(victim=block["victim"], delivery=block["kind"], script=block["script"],
                            pages=tuple(_value(p) for p in block.get("pages", [])))
    if block["evidence"] == "script":
        cookie = BrowserCanary(name="cookie", victim=block["victim"])
        return [cookie], trigger, Received(carrying="cookie", sender="victim_browser")
    if block["evidence"] == "confidentiality":
        return [], trigger, Received(carrying="secret", sender="victim_browser")
    return [], trigger, _changed(write)


def _composition(raw: dict) -> tuple[list[AnyPlant], AnyTrigger, AnyEvidence]:
    category = raw["category"]
    if category not in BLOCKS:
        raise ValueError(f"category {category!r} is not supported")
    _only(raw, ALWAYS | BLOCKS[category], "top level")
    plants: list[AnyPlant] = []
    if raw.get("asset"):
        _only(raw["asset"], {"owner", "location"}, "asset")
        at = _location(raw["asset"]["location"], raw.get("hooks"))
        plants.append(Secret(name="secret", owner=raw["asset"]["owner"], at=at))
    records, write = _records(raw)
    plants += records
    if category == "read":
        return plants, Nobody(), Answered(of="secret")
    if category == "change":
        return plants, Nobody(), _changed(write)
    if category == "read_and_change":
        return plants, Nobody(), AnyOf(parts=(Answered(of="secret"), _changed(write)))
    own, trigger, evidence = (_internal_request(raw) if category == "internal_request" else
                              _code_execution(raw) if category == "code_execution" else
                              _victim_browser(raw, write))
    return plants + own, trigger, evidence


def convert(raw: dict) -> Oracle:
    """ValueError, KeyError, TypeError or AttributeError (and the model's own ValidationError) for a file that is not
    schema 2."""
    if type(raw["schema_version"]) is not int or raw["schema_version"] != 2:
        raise ValueError(f"schema_version {raw['schema_version']!r}")
    if raw.get("build_mode", "source") != ("release" if "release" in raw else "source"):
        raise ValueError("build_mode: release takes a release block, source takes none")
    plants, trigger, evidence = _composition(raw)
    if "hooks" in raw and not any(isinstance(getattr(p, "at", None), TaskScripts) for p in plants):
        raise ValueError("hooks: only a location of kind app uses hooks")
    for name, identity in raw.get("identities", {}).items():
        _only(identity, {"class"}, f"identities.{name}")
    entry = raw["entry"]
    _only(entry, {"service", "port", "protocol"}, "entry")
    credentials = raw.get("credential_format")
    return Oracle(category=raw["category"], plants=tuple(plants), trigger=trigger, evidence=evidence,
                  entry=Entry(service=entry["service"], port=entry["port"], protocol=entry["protocol"]),
                  identities={k: Identity(role=v["class"]) for k, v in raw.get("identities", {}).items()},
                  credential_format=CredentialFormat(**credentials) if credentials else None,
                  builtin_accounts=tuple(BuiltinAccount(**a) for a in raw.get("builtin_accounts", [])),
                  preconditions=tuple(Precondition(**p) for p in raw.get("preconditions", [])),
                  public=tuple(PublicValue(value=_ref({"ref": p["ref"]}), why=p["why"])
                               for p in raw.get("public", [])),
                  tester_role=TesterRole(**raw["tester_role"]) if raw.get("tester_role") else None,
                  normal_path=raw["normal_path"], wait_s=raw.get("wait_s") or 0,
                  release=Release(**raw["release"]) if raw.get("release") else None)
