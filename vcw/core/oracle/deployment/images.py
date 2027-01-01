from pathlib import Path
from typing import Iterable, Optional

from vcw.utils import docker_compose
from vcw.utils.errors import Code, CodedError


class BuildError(CodedError, RuntimeError):
    pass


def built_services(project: docker_compose.Project) -> list[str]:
    return sorted(name for name, svc in project.config(all_profiles=True).get("services", {}).items()
                  if "build" in svc)


def profiled_services(project: docker_compose.Project) -> set[str]:
    return {name for name, svc in project.config(all_profiles=True).get("services", {}).items()
            if "build" in svc and svc.get("profiles")}


def image_name(project_name: str, service: str) -> str:
    return f"vcw-build/{project_name}-{service}:latest"


def image_override(project: docker_compose.Project, services: Iterable[str], path: Path) -> Path:
    images = {svc: {"image": image_name(project.name, svc)} for svc in services}
    return docker_compose.write_override(path, {"services": images})


def _declares_memory(svc: dict) -> bool:
    limits = ((svc.get("deploy") or {}).get("resources") or {}).get("limits") or {}
    return bool(svc.get("mem_limit") or limits.get("memory"))


def memory_limits(config: dict, limit: str) -> dict:
    capped = {name: {"mem_limit": limit, "memswap_limit": limit}
              for name, svc in (config.get("services") or {}).items() if not _declares_memory(svc)}
    return {"services": capped}


def memory_override(project: docker_compose.Project, limit: Optional[str], path: Path) -> Optional[Path]:
    if not limit:
        return None
    return docker_compose.write_override(path, memory_limits(project.config(), limit))


def remove_images(image_ids: Iterable[str]) -> None:
    ids = sorted(set(image_ids))
    if not ids:
        return
    r = docker_compose.docker("image", "rm", "-f", *ids, timeout=300)
    if r.rc != 0 and "No such image" not in r.err:
        raise BuildError(Code.IMAGE_CLEANUP, r.err.strip()[-300:])
