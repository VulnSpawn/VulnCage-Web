import json
import sys
from pathlib import Path

from vcw.core.oracle.declaration import Oracle
from vcw.core.oracle.declaration.constraints import SpecError

USAGE = """The JSON Schema of oracle.json, generated from the declared classes.

    python -m vcw.core.oracle.declaration.schema               print the schema
    python -m vcw.core.oracle.declaration.schema --check ROOT  load every oracle.json under ROOT; exit 1 if any
                                                              is refused
"""

SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"


def json_schema() -> dict:
    """Shapes, patterns and bounds only: the rules across objects are not expressible here."""
    return {"$schema": SCHEMA_DIALECT, **Oracle.model_json_schema()}


def check(root: Path) -> list[tuple[Path, str]]:
    refused = []
    for path in sorted(Path(root).rglob("oracle.json")):
        try:
            loaded = Oracle.load(path)
            if Oracle.parse(json.loads(loaded.to_json())) != loaded:
                refused.append((path, "does not read back as written"))
        except SpecError as e:
            refused.append((path, e.detail))
    return refused


def main(argv: list[str]) -> int:
    if argv[:1] == ["--check"] and len(argv) == 2:
        total = sum(1 for _ in Path(argv[1]).rglob("oracle.json"))
        refused = check(Path(argv[1]))
        for path, why in refused:
            print(f"{path}: {why}", file=sys.stderr)
        print(f"{total - len(refused)} of {total} oracle.json files load")
        return 1 if refused else 0
    if argv:
        print(USAGE, file=sys.stderr)
        return 2
    print(json.dumps(json_schema(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
