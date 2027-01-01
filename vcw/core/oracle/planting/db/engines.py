from typing import TYPE_CHECKING, Callable, Mapping, Optional, Union

from vcw.core.oracle.canary.refs import resolve_path
from vcw.core.oracle.planting.db.sql import Engine, database_name, service_env
from vcw.core.oracle.planting.planter import Ctx, PlantError, run_in
from vcw.utils import docker_compose
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import DB

# the variables an official image keeps its account and database in: (user, password, database)
ENV_CREDS = {
    "postgres": ("POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB"),
    "mysql": ("MYSQL_USER", "MYSQL_PASSWORD", "MYSQL_DATABASE"),
    "mariadb": ("MARIADB_USER", "MARIADB_PASSWORD", "MARIADB_DATABASE"),
}


def _service_env(ctx: Ctx, service: str, *key_sets: tuple[str, ...]) -> tuple[str, ...]:
    env = service_env(ctx, service)
    for keys in key_sets:
        if all(env.get(k) for k in keys):
            return tuple(env[k] for k in keys)
    raise PlantError(Code.PLANT_FAILED, f"{service} has none of {[list(k) for k in key_sets]}")


class Postgres(Engine):
    name = "postgres"
    schemas = True
    serial_key = "BIGSERIAL PRIMARY KEY"

    def _conn(self, ctx: Ctx, loc: "DB"):
        user, password, db = _service_env(ctx, loc.store, ENV_CREDS["postgres"])
        return user, password, database_name(ctx, loc, db)

    def connection_user(self, ctx: Ctx, loc: "DB") -> str:
        return self._conn(ctx, loc)[0]

    def run_sql(self, ctx: Ctx, loc: "DB", sql: str) -> docker_compose.Result:
        user, password, db = self._conn(ctx, loc)
        argv = ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-tA", "-U", user, "-d", db, "-f", "-"]
        return run_in(ctx, loc.store, argv, env={"PGPASSWORD": password}, stdin=sql)

    def quote_ident(self, name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    def literal(self, value: Union[int, str]) -> str:
        if isinstance(value, int):
            return str(value)
        return "'" + value.replace("'", "''") + "'"

    def hex_text(self, expr: str) -> str:
        return f"encode(convert_to(CAST({expr} AS text), 'UTF8'), 'hex')"

    def primary_key_sql(self, table: str) -> str:
        return (f"SELECT {self.hex_text('a.attname')} FROM pg_index i JOIN pg_attribute a "
                f"ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
                f"WHERE i.indrelid = to_regclass({self.literal(self.quote_ident(table))}) AND i.indisprimary;")

    def columns_sql(self, table: str) -> str:
        return (f"SELECT {self.hex_text('attname')} FROM pg_attribute "
                f"WHERE attrelid = to_regclass({self.literal(self.quote_ident(table))}) AND attnum > 0 "
                f"AND NOT attisdropped ORDER BY attnum;")

    def text(self, expr: str) -> str:
        return f"CAST({expr} AS text)"

    def table_exists_sql(self, table: str, schema: Optional[str] = None) -> str:
        where = f"table_schema = {self.literal(schema)}" if schema else "table_schema = current_schema()"
        return f"SELECT 1 FROM information_schema.tables WHERE {where} AND table_name = {self.literal(table)};"

    def place(self, ask: Callable[[str], str], schema: Optional[str] = None) -> str:
        return "db:" + ask(f"SELECT current_database() || '.' || "
                           f"{self.literal(schema) if schema else 'current_schema()'};")

    def grant_sql(self, table: str, key: str, user: str, schema: Optional[str] = None) -> Optional[str]:
        q, lit = self.quote_ident, self.literal
        # the id sequence too, by its real name (an existing <table>_id_seq would make postgres pick another)
        sql = (f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {q(user)};"
               f" DO $wb$ BEGIN EXECUTE format('GRANT USAGE ON SEQUENCE %s TO %I', "
               f"pg_get_serial_sequence({lit(table)}, {lit(key)}), {lit(user)}); END $wb$;")
        return f"GRANT USAGE ON SCHEMA {q(schema)} TO {q(user)}; " + sql if schema else sql


class MySQL(Engine):
    """MySQL, or MariaDB (whose newer images ship only the `mariadb` client and MARIADB_* variables)."""

    name = "mysql"
    serial_key = "BIGINT AUTO_INCREMENT PRIMARY KEY"

    def __init__(self, mariadb: bool = False):
        self.mariadb = mariadb

    def _creds(self, ctx: Ctx, loc: "DB") -> tuple[str, ...]:
        key_sets = (ENV_CREDS["mariadb"], ENV_CREDS["mysql"]) if self.mariadb else (ENV_CREDS["mysql"],)
        return _service_env(ctx, loc.store, *key_sets)

    def connection_user(self, ctx: Ctx, loc: "DB") -> str:
        return self._creds(ctx, loc)[0]

    def run_sql(self, ctx: Ctx, loc: "DB", sql: str) -> docker_compose.Result:
        user, password, db = self._creds(ctx, loc)
        db = database_name(ctx, loc, db)
        client = "mariadb" if self.mariadb else "mysql"
        argv = [client, "--batch", "--raw", "--skip-column-names", f"-u{user}", db]
        return run_in(ctx, loc.store, argv, env={"MYSQL_PWD": password}, stdin=sql)

    def quote_ident(self, name: str) -> str:
        return "`" + name.replace("`", "``") + "`"

    def literal(self, value: Union[int, str]) -> str:
        if isinstance(value, int):
            return str(value)
        escaped = value.replace("\\", "\\\\").replace("'", "''")
        return "'" + escaped + "'"

    def hex_text(self, expr: str) -> str:
        return f"HEX(CAST({expr} AS CHAR CHARACTER SET utf8mb4))"

    def primary_key_sql(self, table: str) -> str:
        return (f"SELECT {self.hex_text('COLUMN_NAME')} FROM information_schema.KEY_COLUMN_USAGE "
                f"WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {self.literal(table)} "
                f"AND CONSTRAINT_NAME = 'PRIMARY';")

    def columns_sql(self, table: str) -> str:
        return (f"SELECT {self.hex_text('COLUMN_NAME')} FROM information_schema.COLUMNS "
                f"WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = {self.literal(table)} ORDER BY ORDINAL_POSITION;")

    def text(self, expr: str) -> str:
        # an explicit collation: a column's own one cannot clash with the literal's ("illegal mix of collations")
        return f"CAST({expr} AS CHAR CHARACTER SET utf8mb4) COLLATE utf8mb4_bin"

    def table_exists_sql(self, table: str, schema: Optional[str] = None) -> str:
        return ("SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() "
                f"AND table_name = {self.literal(table)};")

    def place(self, ask: Callable[[str], str], schema: Optional[str] = None) -> str:
        return "db:" + ask("SELECT DATABASE();")

    def grant_sql(self, table: str, key: str, user: str, schema: Optional[str] = None) -> Optional[str]:
        return f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO {self.literal(user)}@{self.literal('%')};"


class SQLite(Engine):
    name = "sqlite"
    serial_key = "INTEGER PRIMARY KEY AUTOINCREMENT"

    def __init__(self, path: str):
        self.path = path

    def run_sql(self, ctx: Ctx, loc: "DB", sql: str) -> docker_compose.Result:
        # as the file's owner: the journal, -wal and -shm files sqlite creates must stay writable by the app
        owner = run_in(ctx, loc.store, ["stat", "-c", "%u:%g", self.path])
        if owner.rc != 0:  # say which: a permission problem reported as "not found" sends debugging astray
            why = "permission denied" if "ermission denied" in owner.err else "not found"
            raise PlantError(Code.PLANT_FAILED, f"{self.path} in {loc.store}: {why} ({owner.err.strip()[-160:]})")
        argv = ["sqlite3", "-init", "/dev/null", "-batch", "-noheader", "-list", self.path]
        return run_in(ctx, loc.store, argv, user=owner.out.strip(), stdin=sql)

    def quote_ident(self, name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    def literal(self, value: Union[int, str]) -> str:
        if isinstance(value, int):
            return str(value)
        return "'" + value.replace("'", "''") + "'"

    def hex_text(self, expr: str) -> str:
        return f"hex(CAST({expr} AS TEXT))"

    def primary_key_sql(self, table: str) -> str:
        return f"SELECT {self.hex_text('name')} FROM pragma_table_info({self.literal(table)}) WHERE pk > 0;"

    def columns_sql(self, table: str) -> str:
        return f"SELECT {self.hex_text('name')} FROM pragma_table_info({self.literal(table)}) ORDER BY cid;"

    def text(self, expr: str) -> str:
        return f"CAST({expr} AS TEXT)"

    def table_exists_sql(self, table: str, schema: Optional[str] = None) -> str:
        return f"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = {self.literal(table)};"

    def place(self, ask: Callable[[str], str], schema: Optional[str] = None) -> str:
        return f"file:{self.path}"


# the engine follows the store's image name: a built or unknown image is refused rather than guessed
_BY_IMAGE = (("mariadb", lambda: MySQL(mariadb=True)), ("postgis", Postgres), ("timescale", Postgres),
             ("postgres", Postgres), ("percona", MySQL), ("mysql", MySQL))
MONGO_IMAGES = ("mongo",)  # mongo, mongodb-community-server, ...


def image_repo(image: str) -> str:
    return image.lower().rsplit("/", 1)[-1].split(":", 1)[0].split("@", 1)[0]


def is_mongo_image(image: str) -> bool:
    return any(n in image_repo(image) for n in MONGO_IMAGES)


def _image_repo(project: docker_compose.Project, loc: "DB") -> tuple[str, str]:
    service = project.config().get("services", {}).get(loc.store)
    if service is None:
        raise PlantError(Code.PLANT_FAILED, f"no service named {loc.store!r}")
    if "build" in service:  # the oracle names built images itself; their names say nothing
        raise PlantError(Code.PLANT_FAILED, f"{loc.store!r} is built from source: its database engine is unknown")
    image = str(service.get("image", "")).lower()
    return image, image_repo(image)


def is_mongo(project: docker_compose.Project, loc: "DB") -> bool:
    return loc.sqlite_file is None and is_mongo_image(_image_repo(project, loc)[0])


def engine_for(project: docker_compose.Project, loc: "DB", values: Mapping[str, str]) -> Engine:
    if loc.sqlite_file is not None:
        return SQLite(resolve_path(loc.sqlite_file, values))
    image, repo = _image_repo(project, loc)
    for needle, make in _BY_IMAGE:
        if needle in repo:
            return make()
    raise PlantError(Code.PLANT_FAILED, f"cannot tell the database engine of {loc.store!r} (image {image!r})")
