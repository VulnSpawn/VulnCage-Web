import hashlib
import ipaddress
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from vcw.utils.errors import Code
from vcw.utils.proc import CommandError, Result, run


@dataclass(frozen=True)
class Project:
    name: str
    workdir: Path
    files: tuple[Path, ...]

    def base(self) -> list[str]:
        argv = ["docker", "compose", "-p", self.name, "--project-directory", str(self.workdir)]
        for f in self.files:
            argv += ["-f", str(f)]
        return argv

    def with_override(self, path: Path) -> "Project":
        return Project(self.name, self.workdir, (*self.files, Path(path)))

    def compose(self, *args: str, timeout: float, stdin: Optional[str] = None,
                env: Optional[Mapping[str, str]] = None) -> Result:
        """With base_env() and `env` only: compose interpolates ${VAR} in a task's compose file, which would hand the
        oracle's secrets to the application."""
        return run([*self.base(), *args], timeout=timeout, stdin=stdin, env=env or {})

    def config(self, timeout: float = 60, interpolate: bool = True,
               all_profiles: bool = False) -> dict[str, Any]:
        """interpolate=False keeps env_file paths, which are inlined otherwise."""
        extra = [] if interpolate else ["--no-interpolate"]
        profiles = ["--profile", "*"] if all_profiles else []
        r = _check(self.compose(*profiles, "config", *extra, "--format", "json", timeout=timeout),
                   Code.COMPOSE_CONFIG)
        return json.loads(r.out)

    def up(self, timeout: float = 300, build: bool = True) -> None:
        _check(self.compose("up", "-d", "--build" if build else "--no-build", "--wait", "--wait-timeout",
                            str(int(timeout)), timeout=timeout + 60), Code.COMPOSE_UP)

    def down(self, timeout: float = 120) -> None:
        _check(self.compose("down", "-v", "--remove-orphans", "--timeout", "10", timeout=timeout), Code.COMPOSE_DOWN)

    def exec(self, service: str, argv: Sequence[str], *, user: Optional[str] = None,
             stdin: Optional[str] = None, env: Optional[Mapping[str, str]] = None,
             timeout: float = 60, privileged: bool = False) -> Result:
        """privileged: every capability for this one process. Never for task-supplied code (init, hooks): it could read
        the signer and its key."""
        options = [*(["--privileged"] if privileged else []), *(["-u", user] if user is not None else [])]
        for k in env or {}:
            options += ["-e", k]  # value taken from the client's environment, never from argv
        return self.compose("exec", "-T", *options, service, *argv, stdin=stdin, timeout=timeout, env=env)

    def cp_into(self, service: str, src: Path, dest: str, timeout: float = 60) -> None:
        _check(self.compose("cp", str(src), f"{service}:{dest}", timeout=timeout), Code.COMPOSE_CP)

    def container_id(self, service: str, timeout: float = 30, stopped: bool = False) -> str:
        r = _check(self.compose("ps", *(["-a"] if stopped else []), "-q", service, timeout=timeout), Code.COMPOSE_PS)
        ids = r.out.split()
        if len(ids) != 1:
            raise CommandError(Code.COMPOSE_PS, f"{service}: expected one container, found {len(ids)}")
        return ids[0]

    def state(self, service: str, timeout: float = 30, stopped: bool = False) -> "ContainerState":
        cid = self.container_id(service, timeout, stopped)
        r = _check(docker("inspect", "--format", '{"state": {{json .State}}, "restarts": {{.RestartCount}}}', cid,
                          timeout=timeout), Code.DOCKER_INSPECT)
        d = json.loads(r.out)
        s = d["state"]
        health = (s.get("Health") or {}).get("Status")
        # a restarting container has Running true and Pid 0 (seen with `restart: always` and an exiting command)
        running = bool(s.get("Running")) and not s.get("Restarting")
        return ContainerState(cid, s.get("StartedAt", ""), int(s.get("Pid") or 0), running, health,
                              int(s.get("ExitCode") or 0), s.get("Status", ""), int(d.get("restarts") or 0))

    def published_port(self, service: str, container_port: int, timeout: float = 30) -> int:
        r = _check(self.compose("port", service, str(container_port), timeout=timeout), Code.COMPOSE_PORT)
        host_port = r.out.strip().rsplit(":", 1)[-1]
        if not host_port.isdigit():
            raise CommandError(Code.COMPOSE_PORT, f"{service}:{container_port} is not published")
        return int(host_port)


@dataclass(frozen=True)
class ContainerState:
    container_id: str
    started_at: str
    pid: int
    running: bool  # running and not restarting: Docker reports a crash-looping container as Running
    health: Optional[str]  # None: no healthcheck
    exit_code: int = 0
    status: str = ""
    restarts: int = 0

    @property
    def finished(self) -> bool:
        """Exited 0 and not waiting to be restarted (restart: always also exits 0)."""
        return not self.running and self.exit_code == 0 and self.status not in ("restarting", "dead")


def docker(*args: str, timeout: float = 60, env: Optional[Mapping[str, str]] = None) -> Result:
    """env: for the docker client itself, so a value passed with a bare `-e NAME` never shows in argv."""
    return run(["docker", *args], timeout=timeout, env=env)


def _check(r: Result, code: Code) -> Result:
    if r.rc != 0:
        raise CommandError(code, r.err.strip()[-500:] or f"exit {r.rc}")
    return r


def write_override(path: Path, doc: Mapping) -> Path:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(doc))
    return path


HEALTHCHECK_TIMEOUT_S = 30  # Docker's own default for a healthcheck that sets no timeout
HEALTHCHECK_HUNG_RC = 124


def healthcheck_now(cid: str, timeout: Optional[float] = None) -> Result:
    """One run of the healthcheck now: Docker's recorded status turns unhealthy only after `retries` failures in a row,
    so it lags."""
    r = _check(docker("inspect", "--format", "{{json .Config.Healthcheck}}", cid), Code.DOCKER_INSPECT)
    declared = json.loads(r.out) or {}
    test = declared.get("Test") or []
    if test[:1] == ["CMD-SHELL"] and len(test) == 2:
        argv = ["/bin/sh", "-c", test[1]]
    elif test[:1] == ["CMD"] and len(test) > 1:
        argv = list(test[1:])
    else:
        raise CommandError(Code.HEALTHCHECK_MISSING, f"{cid}: no healthcheck test to run ({test!r})")
    limit = timeout or (declared.get("Timeout") or 0) / 1e9 or HEALTHCHECK_TIMEOUT_S
    try:
        return docker("exec", cid, *argv, timeout=limit)
    except CommandError as e:
        if e.code != Code.TIMEOUT:
            raise
        return Result(HEALTHCHECK_HUNG_RC, "", e.detail)


def image_tag(repo: str, directory: Path, files: Sequence[str] = ("Dockerfile",)) -> str:
    digest = hashlib.sha256()
    for name in files:
        digest.update((directory / name).read_bytes())
    return f"{repo}:{digest.hexdigest()[:12]}"


def published_ports(config: dict) -> list[tuple[str, int]]:
    out = []
    for name, svc in sorted(config.get("services", {}).items()):
        for p in svc.get("ports") or []:
            if isinstance(p, dict) and p.get("protocol", "tcp") == "tcp" and p.get("target"):
                out.append((name, int(p["target"])))
    return out


def fixed_subnets(compose_config: dict) -> list[str]:
    """The subnets a compose file pins, each in its canonical spelling."""
    found = set()
    for net in (compose_config.get("networks") or {}).values():
        for cfg in ((net or {}).get("ipam") or {}).get("config") or []:
            if isinstance(cfg, dict) and cfg.get("subnet"):
                found.add(str(ipaddress.ip_network(str(cfg["subnet"]), strict=False)))
    return sorted(found)
