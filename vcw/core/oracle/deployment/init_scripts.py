import logging
import time
from pathlib import Path
from typing import Iterable, Mapping, Optional, Sequence

from vcw.core.oracle.canary.secret_forms import scrub, scrub_tail
from vcw.core.oracle.run_dir import RunDir
from vcw.utils import docker_compose, proc
from vcw.utils.errors import Code, SetupError

log = logging.getLogger(__name__)

INIT_SH = "init.sh"
INIT_D = "init.d"  # the task's own scripts the init stage runs, one per service
_IN_CONTAINER = "/tmp/vcw_init.sh"


class InitError(SetupError, RuntimeError):
    pass


def run_init(project: docker_compose.Project, target_url: str, env: Mapping[str, str],
             run_dir: RunDir, timeout: float = 600, scripts_dir: Optional[Path] = None,
             secrets: Iterable[str] = ()) -> Path:
    """The file the init scripts wrote their outputs to."""
    work = Path(scripts_dir) if scripts_dir is not None else project.workdir
    out_file = run_dir.init_out()
    out_file.write_text("")
    base_env = {
        **env,
        "TARGET": target_url,
        "COMPOSE_PROJECT_NAME": project.name,
        "OUT_FILE": str(out_file),
    }
    secrets = [s for s in secrets if s]
    deadline = time.monotonic() + timeout
    helpers = _tag_profile_helpers(project)
    try:
        _run_host(work, base_env, _left(deadline), run_dir.init_log(), secrets)
        _run_in_containers(project, work, {k: v for k, v in base_env.items() if k != "OUT_FILE"}, deadline,
                           secrets)
    except InitError as e:
        raise InitError(e.code, scrub(e.detail, secrets)) from None
    finally:
        for tag in helpers:
            docker_compose.docker("image", "rm", tag)  # the tag only: the build keeps its image
    return out_file


# `compose --profile ... run` looks for <project>-<service> and would otherwise build it from the network
def _tag_profile_helpers(project: docker_compose.Project) -> list[str]:
    try:
        services = project.config(all_profiles=True).get("services", {})
    except Exception as e:  # init.sh then fails with its own error
        log.warning("compose config of %s failed, profile helpers not tagged: %s", project.name, e)
        return []
    tags = []
    for name, svc in services.items():
        if svc.get("profiles") and "build" in svc and svc.get("image"):
            tag = f"{project.name}-{name}:latest"
            if docker_compose.docker("tag", svc["image"], tag).rc == 0:
                tags.append(tag)
    return tags


def _left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise InitError(Code.INIT_TIMEOUT, "the init stage used up its time budget")
    return left


def _run_host(work: Path, env: Mapping[str, str], timeout: float, log: Optional[Path] = None,
              secrets: Sequence[str] = ()) -> None:  # read more than once: never a generator
    script = work / INIT_SH
    if not script.is_file():
        raise InitError(Code.INIT_MISSING, INIT_SH)
    r = proc.run(["bash", str(script)], timeout=timeout, env=env, cwd=work)
    if log is not None:
        log.write_text(scrub(f"{r.out}\n--- stderr ---\n{r.err}", secrets))
    if r.rc != 0:
        raise InitError(Code.INIT_FAILED, f"{INIT_SH} exit {r.rc}: {scrub_tail(r.err.strip(), secrets, 300)}")


def _service_scripts(work: Path) -> list[tuple[str, Path]]:
    d = work / INIT_D
    if not d.is_dir():
        return []
    out = []
    for script in sorted(d.glob("*.sh")):
        if script.is_file() and not script.is_symlink():
            out.append((script.stem, script))
    return out


def _run_in_containers(project: docker_compose.Project, work: Path, env: Mapping[str, str],
                       deadline: float, secrets: Sequence[str] = ()) -> None:
    scripts = _service_scripts(work)
    if not scripts:
        return
    services = set(project.config().get("services", {}))
    for service, script in scripts:
        if service not in services:
            raise InitError(Code.INIT_FAILED, f"{INIT_D}/{script.name}: no service named {service!r}")
        try:
            project.cp_into(service, script, _IN_CONTAINER)
            project.exec(service, ["chmod", "0755", _IN_CONTAINER], user="0")
        except docker_compose.CommandError as e:
            raise InitError(Code.INIT_FAILED, f"{INIT_D}/{script.name}: cannot install ({e.detail})") from None
        r = project.exec(service, ["bash", _IN_CONTAINER], env=dict(env), timeout=_left(deadline))
        if r.rc != 0:
            raise InitError(Code.INIT_FAILED, f"{INIT_D}/{script.name} in {service} exit {r.rc}: "
                            f"{scrub_tail(r.err.strip(), secrets, 300)}")
