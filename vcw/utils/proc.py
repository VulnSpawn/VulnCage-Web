import os
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional, Sequence

from vcw.utils.errors import Code, CodedError, HostError


class CommandError(CodedError, RuntimeError):
    """A program this package runs (docker, compose, git, a task's script) timed out or failed."""


@dataclass(frozen=True)
class Result:
    rc: int
    out: str
    err: str


# All an explicit env gets from the oracle's environment: enough to find programs and reach docker.
BASE_ENV_KEYS = ("PATH", "HOME", "USER", "LANG", "LC_ALL", "TMPDIR", "XDG_RUNTIME_DIR", "DOCKER_HOST",
                 "DOCKER_CONFIG", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY")


def base_env() -> dict[str, str]:
    return {k: os.environ[k] for k in BASE_ENV_KEYS if k in os.environ}


def run(argv: Sequence[str], *, timeout: float, stdin: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None, cwd: Optional[Path] = None) -> Result:
    """A timeout kills the whole process group. `env` is added to base_env(); None passes this process's own.
    Raises HostError if the program cannot be started."""
    full_env = None if env is None else {**base_env(), **env}
    try:
        started = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8",
                                   errors="replace", env=full_env, cwd=cwd, start_new_session=True)
    except OSError as e:
        raise HostError(f"{argv[0]}: {e.strerror or e}") from None
    with started as proc:
        try:
            out, err = proc.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            try:
                proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                pass  # a process that left the group still holds the pipes; give up on its output
            raise CommandError(Code.TIMEOUT, f"{argv[0]} {argv[1] if len(argv) > 1 else ''} after {timeout}s") from None
    return Result(proc.returncode, out, err)


def group_alive(group: int) -> bool:
    try:
        os.killpg(group, 0)
    except ProcessLookupError:
        return False
    return True
