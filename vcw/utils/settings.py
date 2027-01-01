import functools
import os
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import ValidationError

from vcw.model.settings import ConfigError, Settings

_PACKAGE = Path(__file__).parents[1]
_EXAMPLE_NAME = "settings.example.yaml"
# The example a user copies: config/settings.example.yaml of the repository. No command reads it as settings, so
# nothing is in effect that the user has not seen in a file of their own. A built package carries it inside `vcw`
# (pyproject.toml, force-include), so an installed copy is looked for there first.
EXAMPLE = next((p for p in (_PACKAGE / _EXAMPLE_NAME,) if p.is_file()), _PACKAGE.parent / "config" / _EXAMPLE_NAME)
# The project directory: the repository, or the current directory for an installed copy, which has none. A relative
# path in a settings file is under it, so the data is found from whichever directory a command is run in.
ROOT = EXAMPLE.parents[1] if EXAMPLE.parent.name == "config" else Path.cwd()
USER_ENV = "VCW_SETTINGS"
USER_FILE = ROOT / "config" / "settings.yaml"  # the copy: beside the example, and not under version control
ENV = {"VCW_RUN_ROOT": ("paths", "run_root"), "VCW_REPO_CACHE": ("paths", "repo_cache"), "VCW_DATA": ("paths", "data"),
       "VCW_SUBNET_LOCKS": ("paths", "subnet_locks"),
       "VCW_HELPER_IMAGE": ("helper_image",)}
ENV_OF = {keys[-1]: name for name, keys in ENV.items()}
ONE_COMMAND = {"providers", "roles", "concurrency"}
# The one Claude Code version this release is built and checked against: the intermediary's plugin was checked with it
# (older ones may lack workflows), `vcw doctor` warns below it, `vcw run` pins the agent container to it and the
# Harbor export fills it into its Dockerfile.
CLAUDE_CODE = "2.1.292"


def read_yaml(path: Path) -> dict[str, Any]:
    try:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"{path}: {e}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: expected a map")
    return raw


def _over(base: dict[str, Any], top: dict[str, Any]) -> dict[str, Any]:
    """`providers` and `roles` are replaced whole: a --config file that names its own model does not inherit the
    other providers of the settings file."""
    out = dict(base)
    for key, value in top.items():
        nested = isinstance(value, dict) and isinstance(base.get(key), dict) and key not in ("providers", "roles")
        out[key] = _over(base[key], value) if nested else value
    return out


def _with_env(raw: dict[str, Any]) -> dict[str, Any]:
    for name, keys in ENV.items():
        if os.environ.get(name):
            section = raw if len(keys) == 1 else {**(raw.get(keys[0]) or {})}
            # a path typed in a shell is relative to where it was typed, as everywhere else
            section[keys[-1]] = str(Path(os.environ[name]).expanduser().absolute()) if keys[0] == "paths" \
                else os.environ[name]
            raw = section if len(keys) == 1 else {**raw, keys[0]: section}
    return raw


def _under_the_project(raw: dict[str, Any]) -> dict[str, Any]:
    """A relative path of `paths` is under the project directory, whichever directory the command is run in."""
    paths = raw.get("paths")
    if not isinstance(paths, dict):
        return raw
    return {**raw, "paths": {key: str(ROOT / Path(value).expanduser()) if isinstance(value, str) else value
                             for key, value in paths.items()}}


def user_file() -> Optional[Path]:
    named = os.environ.get(USER_ENV)
    if named:
        return Path(named)
    return USER_FILE if USER_FILE.is_file() else None


def require_user_file() -> Path:
    """The user's own settings file, the only one read: copying the example is how a user comes to read every
    setting, and the model access they ask for, before the first run."""
    user = user_file()
    if user is None:
        raise ConfigError(f"no settings file. Run\n  cp {EXAMPLE} {USER_FILE}\nand read the copy; "
                          f"or name another file in ${USER_ENV}")
    return user


def _for_one_command(path: Path) -> dict[str, Any]:
    """`paths` and `helper_image` are read by every process of a run, which only the user's file and the
    environment reach."""
    raw = read_yaml(path)
    other = sorted(set(raw) - ONE_COMMAND)
    if other:
        raise ConfigError(f"{path}: {other[0]} cannot be set by --config; use {USER_FILE}, ${USER_ENV} or the "
                          f"VCW_* variables")
    return raw


def read(path: Optional[Path] = None) -> dict[str, Any]:
    """The user's file, under `path` (the file a command was given). Nothing lies under the user's file: a setting
    it leaves out is an error, not a default."""
    raw = read_yaml(require_user_file())
    return raw if path is None else _over(raw, _for_one_command(path))


def load(path: Optional[Path] = None) -> Settings:
    try:
        return Settings.model_validate(_under_the_project(_with_env(read(path))))
    except ValidationError as e:
        read_from = ", ".join(str(p) for p in (user_file(), path) if p is not None)
        lines = "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors())
        raise ConfigError(f"settings ({read_from}, VCW_* variables): {lines}") from None


@functools.lru_cache
def get_settings() -> Settings:
    return load()
