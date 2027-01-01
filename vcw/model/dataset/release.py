import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Optional

from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError

from vcw.model.dataset.member import MEMBER_FILE, advisory
from vcw.utils.errors import InputError
from vcw.utils.files import Unreadable, read_json
from vcw.utils.git import Mirror
from vcw.utils.settings import ENV_OF, get_settings

DATA_ENV = ENV_OF["data"]
RELEASE_FILE, USE_FILE = "release.json", "images.json"
TASKS_DIR, MEMBERS_DIR, SOURCES_DIR = "tasks", "members", "sources"
TASK_FILE = "task.json"
# Read by the adapter only, never given to an agent.
INTERFACES_FILE = "interfaces.md"
GET_DATA = "see the README, 'Download the Dataset'"
EXECUTABLE, EMPTY_DIRS = "executable", "empty_dirs"  # release.json: what a download does not carry
EXEC_BITS = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH


class LayoutError(InputError):
    pass


class _Row(BaseModel):
    """A task directory's task.json, in the order its fields are reported in. Other keys are left alone: a release
    writes more about a task than a run reads."""
    model_config = ConfigDict(frozen=True)

    task_id: StrictStr
    app: StrictStr
    repo: StrictStr
    base_commit: StrictStr
    base_tree: StrictStr
    release: StrictStr
    members: Annotated[tuple[StrictStr, ...], Field(min_length=1)]


def task_dirname(app: str, base: str) -> str:
    return f"{app}-{base[:12]}"


def task_id(app: str, base: str) -> str:
    return f"{app}@{base[:12]}"


@dataclass(frozen=True)
class Task:
    root: Path
    task_id: str
    app: str
    repo: str
    base_commit: str
    base_tree: str
    release: str
    members: tuple[str, ...]

    @classmethod
    def load(cls, root: Path) -> "Task":
        """The task directory's own task.json, and a kit for every member it lists."""
        path = Path(root) / TASK_FILE
        try:
            raw = read_json(path)
        except Unreadable as e:
            raise LayoutError(str(e)) from e
        task = parse_task(raw, Path(root))
        absent = [c for c in task.members if not (task.member_dir(c) / MEMBER_FILE).is_file()]
        if absent:
            raise LayoutError(f"{root}: no kit for {', '.join(absent)} ({GET_DATA})")
        return task

    def source_pack(self) -> Optional[Path]:
        """The release's own copy of the commits this task reads of its repository, when it ships one."""
        pack = self.root.parents[1] / SOURCES_DIR / f"{self.root.name}.pack"
        return pack if pack.is_file() else None

    def repository(self, repo_cache: Optional[Path]) -> Mirror:
        """The task's repository in the cache: made from the release's own pack when it ships one, cloned
        otherwise."""
        return Mirror.of(self.repo, cache=repo_cache, pack=self.source_pack())

    def source_tree(self, repo_cache: Optional[Path], dest: Path) -> Path:
        """The application's source at the commit the release names, exported into `dest`. Checked against
        base_tree: an upstream that rewrote or lost the commit stops here."""
        repository = self.repository(repo_cache)
        commit = repository.resolve(self.base_commit)
        tree = repository.tree_of(commit)
        if tree != self.base_tree:
            raise LayoutError(f"{self.task_id}: {self.repo} {commit[:12]} has tree {tree[:12]}, the release says "
                              f"{self.base_tree[:12]}; the upstream history changed")
        repository.export(commit, dest)
        return dest

    def member_dir(self, cve: str) -> Path:
        """One member's kit. What is inside it is `Member`'s to name."""
        return self.root / MEMBERS_DIR / cve

    def advisories(self) -> dict[str, str]:
        return {c: advisory(self.member_dir(c)) for c in self.members}

    @property
    def interfaces_file(self) -> Path:
        return self.root / INTERFACES_FILE

    def interface_list(self) -> Optional[str]:
        path = self.interfaces_file
        if not path.is_file():
            return None
        return path.read_text(encoding="utf-8").strip() or None


@dataclass(frozen=True)
class Release:
    root: Path

    @classmethod
    def all_in(cls, root: Path) -> list["Release"]:
        return sorted((cls(p) for p in root.iterdir() if (p / RELEASE_FILE).is_file()), key=lambda r: r.name) \
            if root.is_dir() else []

    @classmethod
    def open(cls, name: Optional[str] = None, root: Optional[Path] = None) -> "Release":
        root = Path(root or get_settings().paths.data)
        found = cls.all_in(root)
        if not found:
            raise LayoutError(f"no release in {root} (set --data or {DATA_ENV}; {GET_DATA})")
        if name is None:
            return found[-1].restore_modes()
        for r in found:
            if r.name == name:
                return r.restore_modes()
        raise LayoutError(f"no release {name!r}; have {', '.join(r.name for r in found)}")

    @property
    def name(self) -> str:
        return self.root.name

    @property
    def use_table(self) -> Path:
        return self.root / USE_FILE

    @property
    def release_file(self) -> Path:
        return self.root / RELEASE_FILE

    @property
    def tasks_dir(self) -> Path:
        return self.root / TASKS_DIR

    def task_dirs(self) -> list[Path]:
        d = self.tasks_dir
        return sorted(p for p in d.iterdir() if (p / TASK_FILE).is_file()) if d.is_dir() else []

    def tasks(self) -> list[Task]:
        return [Task.load(p) for p in self.task_dirs()]

    def find_task(self, name: str) -> Task:
        dirs = self.task_dirs()
        exact = [p for p in dirs if p.name == name or p.name == name.replace("@", "-")]
        if exact:
            return Task.load(exact[0])
        by_app = [p for p in dirs if p.name.rsplit("-", 1)[0] == name]
        if len(by_app) == 1:
            return Task.load(by_app[0])
        if by_app:
            raise LayoutError(f"{name}: {len(by_app)} versions in {self.name}; name one: "
                              f"{', '.join(p.name for p in by_app)}")
        raise LayoutError(f"no task {name!r} in {self.root} ({len(dirs)} tasks; `vcw list` shows them)")

    def _listed(self, record: dict, key: str) -> list[Path]:
        """Each inside the release: release.json is downloaded data."""
        names = record.get(key, [])
        if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
            raise LayoutError(f"{self.release_file}: {key} is not a list of paths")
        root = self.root.resolve()
        paths = [self.root / n for n in names]
        outside = [n for n, p in zip(names, paths) if not p.resolve().is_relative_to(root) or p.resolve() == root]
        if outside:
            raise LayoutError(f"{self.release_file}: {key} names a path outside the release: {outside[0]}")
        return paths

    def restore_modes(self) -> "Release":
        """A download carries file contents only (seen 2026-12-12: scripts lost their executable bit, empty
        directories were dropped). Writes only what is missing, so a complete copy can be read-only."""
        try:
            record = read_json(self.release_file)
        except Unreadable as e:
            raise LayoutError(str(e)) from e
        try:
            for d in self._listed(record, EMPTY_DIRS):
                d.mkdir(parents=True, exist_ok=True)
            for f in self._listed(record, EXECUTABLE):
                if not f.is_file():
                    raise LayoutError(f"{f}: listed in {RELEASE_FILE} but missing ({GET_DATA})")
                mode = f.stat().st_mode
                if not mode & stat.S_IXUSR:
                    f.chmod(mode | EXEC_BITS)
        except (OSError, ValueError, RuntimeError) as e:  # a name no path can hold, a loop of links
            raise LayoutError(f"{self.root}: cannot restore a file mode or directory the release needs ({e}); "
                              f"make the data root writable once") from e
        return self


def _why(e: ValidationError) -> str:
    """What the row lacks, in the words it has always been said in."""
    missing = [str(x["loc"][0]) for x in e.errors() if x["type"] == "missing"]
    if missing:
        return f"missing {', '.join(missing)}"
    first = e.errors()[0]
    if first["type"] == "too_short" and first["loc"] == ("members",):
        return "no members"
    return f"{'.'.join(str(key) for key in first['loc'])}: {first['msg']}"


def parse_task(raw: object, root: Path) -> Task:
    """A task directory's task.json, checked as it is read. Touches no disk: whether each member's kit is really
    there is `Task.load`'s check, made after this one so the faults are reported in the order they always were."""
    path = Path(root) / TASK_FILE
    try:
        row = _Row.model_validate(raw)
    except ValidationError as e:
        raise LayoutError(f"{path}: {_why(e)}") from None
    if row.task_id != task_id(row.app, row.base_commit) or \
            Path(root).name != task_dirname(row.app, row.base_commit):
        raise LayoutError(f"{path}: task_id {row.task_id!r} and directory {Path(root).name!r} do not match "
                          f"{row.app} at {row.base_commit[:12]}")
    return Task(Path(root), row.task_id, row.app, row.repo, row.base_commit, row.base_tree, row.release,
                row.members)
