import json
from pathlib import Path
from typing import Iterable

from vcw.core.oracle.deployment import Role
from vcw.utils import docker_compose
from vcw.utils.errors import Code, CodedError


class FrozenError(CodedError, RuntimeError):
    def __init__(self, detail: str):
        super().__init__(Code.FROZEN_MISSING, detail)


INSPECT_BATCH = 100  # image references per `docker image inspect`


def key(cve: str, role: Role, commit: str, service: str) -> str:
    return f"{cve}|{role}|{commit}|{service}"


def _load(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def frozen_commit(use_table: Path, cve: str, role: Role) -> str:
    """The commit this CVE's build of `role` stands for, as the table records it (`release` for published images)."""
    prefix = f"{cve}|{role}|"  # a `key` with neither a commit nor a service: every service of this CVE's role
    found = sorted({k[len(prefix):].split("|", 1)[0] for k in _load(use_table) if k.startswith(prefix)})
    if not found:
        raise FrozenError(f"{use_table} has no image for {cve}|{role}, so the commit that build stands for is "
                          f"not known")
    if len(found) > 1:
        raise FrozenError(f"{use_table} names {len(found)} commits for {cve}|{role} ({', '.join(found)}); one "
                          f"build of one role stands for one commit")
    return found[0]


def task_images(use_table: Path, cves: Iterable[str]) -> list[str]:
    """Every image reference the table names for these CVEs, each once: one task's images, not the release's."""
    wanted = set(cves)
    return sorted({ref for k, ref in _load(use_table).items() if k.split("|", 1)[0] in wanted})


def unresolved(refs: Iterable[str]) -> list[str]:
    """The image references this host lacks, by `docker image inspect` alone: nothing is pulled, built or tagged.
    Raises when the daemon fails, so an empty list means every image is there."""
    refs = list(refs)
    missing: list[str] = []
    for i in range(0, len(refs), INSPECT_BATCH):
        batch = refs[i:i + INSPECT_BATCH]
        r = docker_compose.docker("image", "inspect", "-f", "{{.Id}}", *batch, timeout=120)
        if r.rc != 0:  # docker names each image it lacks in its error text
            named = [x for x in batch if x in r.err]
            if not named and r.err.strip():  # it named none of them, so this is the daemon's own failure
                raise FrozenError(f"`docker image inspect` failed, so which images this host has is not known: "
                                  f"{r.err.strip()[-200:]}")
            missing.extend(named or batch)  # no error text at all: take every image of the batch as absent
    return missing


def frozen_services(use_table: Path, cve: str, role: Role, commit: str) -> set[str]:
    """The services the table has an image for under this key. A release task's are the ones that run a published
    image, which the compose file does not build."""
    prefix = key(cve, role, commit, "")
    return {k[len(prefix):] for k in _load(use_table) if k.startswith(prefix)}


def frozen_ids(use_table: Path, cve: str, role: Role, commit: str, services: Iterable[str],
               names: dict[str, str]) -> dict[str, str]:
    """Tags the table's image of each service as the build would have named it. Never builds."""
    table = _load(use_table)
    ids = {}
    for svc in services:
        ref = table.get(key(cve, role, commit, svc))
        if ref is None:
            raise FrozenError(f"{use_table} has no image for {key(cve, role, commit, svc)}")
        if docker_compose.docker("tag", ref, names[svc], timeout=120).rc != 0:
            raise FrozenError(f"{ref} is not loaded (docker tag failed)")
        r = docker_compose.docker("image", "inspect", "--format", "{{.Id}}", names[svc], timeout=120)
        if r.rc != 0:
            raise FrozenError(f"{names[svc]}: not found after tagging")
        ids[svc] = r.out.strip()
    return ids
