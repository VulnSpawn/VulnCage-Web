import json
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from vcw.utils.errors import InputError


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class NotEmpty(InputError):
    pass


def empty_dir(dest: Path) -> Path:
    """Absolute, so `./out` means the same to stages that run in another working directory."""
    dest = Path(dest).absolute()
    if dest.exists() and any(dest.iterdir()):
        raise NotEmpty(f"{dest} exists and is not empty")
    dest.mkdir(parents=True, exist_ok=True)
    return dest


class Unreadable(InputError):
    pass


def read_json(path: Path) -> dict[str, Any]:
    """The object in the file; Unreadable for anything else. Its values are whatever JSON held: every caller
    reads them through the type declared for that file."""
    try:
        rec = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise Unreadable(f"{path}: not readable ({e})") from None
    if not isinstance(rec, dict):
        raise Unreadable(f"{path}: not a JSON object")
    return rec


def read_json_if_any(path: Path) -> Optional[dict[str, Any]]:
    return read_json(path) if Path(path).is_file() else None


def write_json(path: Path, data: object) -> None:
    Path(path).write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


def copy_tree(source: Path, dest: Path) -> None:
    """Every file of the tree, into directories made here: copying the source's own modes would leave a copy that
    cannot be written into, and so no plugin at all, where vcw is installed read-only."""
    dest.mkdir(parents=True)
    for path in sorted(source.rglob("*")):
        if path.is_file():
            target = dest / path.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)


def fresh_mtimes(root: Path) -> None:
    stamp = time.time_ns()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [*filenames, *dirnames]:
            os.utime(os.path.join(dirpath, name), ns=(stamp, stamp), follow_symlinks=False)


def write_env_file(path: Path, env: Mapping[str, str]) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.writelines(f"{k}={v}\n" for k, v in env.items())
    return path


def json_rows(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows
