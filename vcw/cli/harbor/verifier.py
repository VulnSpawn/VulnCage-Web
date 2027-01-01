import re
import shutil
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any

import yaml
from packaging.requirements import Requirement

import vcw
from vcw.cli.harbor import TEMPLATE
from vcw.model.dataset.release import EMPTY_DIRS, EXECUTABLE, RELEASE_FILE, TASKS_DIR, USE_FILE, LayoutError, Release, Task
from vcw.model.settings import Settings
from vcw.utils.errors import InputError
from vcw.utils.files import Unreadable, read_json, write_json
from vcw.utils.settings import EXAMPLE, ONE_COMMAND, read_yaml

VERIFIER_TIMEOUT_MIN = 360
PASSED_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN")
TASK_SETTINGS = "settings.yaml"  # under the task's tests/: the settings its verifier scores with
DISTRIBUTION = "vulncage-web"  # the name this package is installed under (pyproject.toml), which is not `vcw`
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class Verifier:
    """The task's tests/: Harbor's verifier. With scoring it runs `vcw evaluate` on the submission, from a copy of
    this package and of the task's own release; without, it only counts the scripts handed in."""
    release: Release
    task: Task
    settings: Settings
    scoring: bool
    images: dict[str, str] = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "images", self._images() if self.scoring else {})

    @staticmethod
    def passed_env(cfg: Settings) -> tuple[str, ...]:
        """The variables `harbor run` hands the verifier from its shell: the model keys, and every variable the
        roles' provider sets through `env` or `secret_env`."""
        providers = [cfg.providers[role.provider] for _, role in cfg.roles]
        named = sorted({name for p in providers for name in (*p.env, *p.secret_env)} - set(PASSED_ENV))
        bad = [name for name in named if not _ENV_NAME.fullmatch(name)]
        if bad:
            raise InputError(f"providers: {bad[0]!r} is not a name an environment variable can have")
        return (*PASSED_ENV, *named)

    @staticmethod
    def requirements() -> str:
        """This package's dependencies at the versions installed here: a trial is scored with what this host runs."""
        needed = (Requirement(r) for r in metadata.requires(DISTRIBUTION) or ())
        names = sorted(r.name for r in needed if r.marker is None)
        return "".join(f"{name}=={metadata.version(name)}\n" for name in names)

    def _images(self) -> dict[str, str]:
        release, task = self.release, self.task
        try:
            table = read_json(release.use_table)
        except Unreadable as e:
            raise LayoutError(f"release {release.name} has no usable image table ({release.use_table}): scoring "
                              f"cannot be made part of the task (use --no-scoring)") from e
        rows = {key: ref for key, ref in table.items() if key.split("|")[0] in task.members}
        without = sorted(set(task.members) - {key.split("|")[0] for key in rows})
        if without:
            raise LayoutError(f"release {release.name}: no image in {release.use_table.name} for "
                              f"{', '.join(without[:5])}{' ...' if len(without) > 5 else ''}: scoring cannot be "
                              f"made part of the task (use --no-scoring)")
        return rows

    def env_names(self) -> tuple[str, ...]:
        return self.passed_env(self.settings) if self.scoring else ()

    def release_record(self) -> dict[str, Any]:
        """The release's record for a copy that holds this task only: opening a release needs every file it lists."""
        record = read_json(self.release.root / RELEASE_FILE)
        own = f"{TASKS_DIR}/{self.task.root.name}/"
        kept = {key: [p for p in record.get(key, []) if p.startswith(own)] for key in (EXECUTABLE, EMPTY_DIRS)}
        return {**record, **kept}

    def settings_yaml(self) -> str:
        """The settings the verifier scores with: the whole file, since a settings file has nothing under it.
        Providers' `env` and `secret_env` are left out since they may hold keys; those variables come from the
        `harbor run` shell instead (`passed_env`). The rest is the example's, not this host's: a path of this host
        means nothing in the verifier's container."""
        kept = self.settings.model_dump(mode="json", include={**{key: True for key in ONE_COMMAND},
                                                              "providers": {"__all__": {"model", "no_images"}}})
        container = {key: value for key, value in read_yaml(EXAMPLE).items() if key not in ONE_COMMAND}
        return yaml.safe_dump({**container, **kept}, sort_keys=True)

    def write(self, tests: Path, context: dict[str, Any]) -> None:
        TEMPLATE.render("tests/test.sh", tests / "test.sh", context)
        if not self.scoring:
            return
        TEMPLATE.render("tests/Dockerfile", tests / "Dockerfile", context)
        (tests / "requirements.txt").write_text(self.requirements(), encoding="utf-8")
        TEMPLATE.copy("tests/docker-compose.yaml", tests / "docker-compose.yaml")
        shutil.copytree(Path(vcw.__file__).parent, tests / "pkg" / "vcw", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(EXAMPLE, tests / "pkg" / "vcw" / EXAMPLE.name)  # in a source tree it is beside `vcw`
        (tests / TASK_SETTINGS).write_text(self.settings_yaml(), encoding="utf-8")
        data = tests / "data" / self.release.name
        data.mkdir(parents=True)
        write_json(data / RELEASE_FILE, self.release_record())
        write_json(data / USE_FILE, self.images)
        shutil.copytree(self.task.root, data / TASKS_DIR / self.task.root.name)
