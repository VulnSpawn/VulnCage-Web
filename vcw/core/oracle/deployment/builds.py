import logging
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from vcw.core.oracle.deployment import Role, frozen, images
from vcw.core.oracle.deployment.images import BuildError
from vcw.core.oracle.deployment.policy import PolicyError, check_policy
from vcw.core.oracle.deployment.stage import StageError, remove_stage, stage
from vcw.core.oracle.run_dir import RunDir
from vcw.model.dataset.member import Member
from vcw.utils import docker_compose
from vcw.utils.errors import Code, CodedError
from vcw.utils.git import Mirror, SourceError

log = logging.getLogger(__name__)


# A fix-commit task compares the fix with its first parent, a version-pair task two release tags.
@dataclass(frozen=True)
class Versions:
    vulnerable: str
    fixed: str


def versions(mirror: Mirror, meta: Member) -> Versions:
    """The two commits a member declares, resolved from its repository. Scoring reads the frozen table instead."""
    if meta.pair is not None:
        return Versions(mirror.resolve(meta.pair.vulnerable_commit), mirror.resolve(meta.pair.fixed_commit))
    fix = mirror.resolve(meta.fix_commit)
    return Versions(mirror.first_parent(fix), fix)


class Fail(CodedError):
    pass


@dataclass(frozen=True)
class Build:
    stage_dir: Path
    project_name: str
    override: Path
    image_ids: dict[str, str]  # service -> the image id the run checks it against
    commit: str = ""


@dataclass(frozen=True)
class Builds:
    fix: str
    vulnerable: Build
    fixed: Build
    base: str = ""  # the vulnerable build's commit


@dataclass
class Resources:
    """What a verification made and `cleanup` takes away again."""
    images: list[str] = field(default_factory=list)  # image names, as a build would have tagged them
    stages: list[Path] = field(default_factory=list)


# (role, that role's commit) -> its build. Whoever verifies says where the images come from.
Make = Callable[[Role, str], Build]


@dataclass(frozen=True)
class Staged:
    """One role's compose project, before its images are settled. Whoever staged it says where those come from:
    the frozen table (`from_table`) or a build of the application's source."""
    stage_dir: Path
    project: docker_compose.Project
    name: str
    services: list[str]  # built from source by the compose file
    images_json: Path  # where this role's image override is written


def stage_role(meta: Member, task_copy: Path, run_dir: RunDir, role: Role, res: Resources) -> Path:
    """The task's files copied as this role's compose project directory, before anything is added to it.
    `task_copy`: the run's own copy of the task's files, which every step reads instead of the task."""
    stage_dir = run_dir.stage(role)
    res.stages.append(stage_dir)
    return stage(task_copy, meta.source_dir, stage_dir)


def project_of(stage_dir: Path, task_copy: Path, run_dir: RunDir, role: Role, res: Resources) -> Staged:
    """That directory as a compose project under the compose policy: whatever a build adds to the stage is in it
    by now. The compose file is the run's copy of the task's, never the stage's."""
    name = f"wb-{uuid.uuid4().hex[:10]}-{role[:3]}"
    p = docker_compose.Project(name, stage_dir, (task_copy / "docker-compose.yml",))
    try:
        check_policy(p.config(), p.config(interpolate=False), stage_dir)
    except PolicyError as e:
        raise Fail(e.code, e.detail) from None
    services = images.built_services(p)
    res.images.extend(images.image_name(name, svc) for svc in services)
    return Staged(stage_dir, p, name, services, run_dir.images(role))


def build_of(s: Staged, override: Path, ids: dict[str, str], commit: str = "") -> Build:
    """One role's build from the image id of each of its services."""
    # profile-only services (init helpers) run no container, so the run does not check their images
    profiled = images.profiled_services(s.project)
    return Build(s.stage_dir, s.name, override, {k: i for k, i in ids.items() if k not in profiled}, commit)


def from_table(s: Staged, meta: Member, role: Role, commit: str, use_table: Path, res: Resources) -> Build:
    """The frozen table's image of every service the compose file builds and of every other service the table names,
    each tagged as a build would have named it and each tag removed when the run ends. Never builds."""
    services = sorted(set(s.services) | frozen.frozen_services(use_table, meta.cve, role, commit))
    names = {svc: images.image_name(s.name, svc) for svc in services}
    res.images.extend(names.values())
    override = images.image_override(s.project, services, s.images_json)
    return build_of(s, override, frozen.frozen_ids(use_table, meta.cve, role, commit, services, names), commit)


def task_versions(mirror: Mirror, meta: Member) -> Versions:
    try:
        return versions(mirror, meta)
    except SourceError as e:
        what = "version pair" if meta.pair else "fix commit"
        raise Fail(Code.FIXED_RUN_INCOMPLETE, f"{what}: {e.code}: {e.detail}") from None


def frozen_versions(use_table: Path, cve: str) -> Versions:
    """The commits scoring keys the frozen table by, as the table itself records them. Scoring reads no repository
    for them: a release of the dataset states what each of a CVE's two builds was made at."""
    return Versions(frozen.frozen_commit(use_table, cve, Role.VULNERABLE),
                    frozen.frozen_commit(use_table, cve, Role.FIXED))


def frozen_make(meta: Member, task_copy: Path, run_dir: RunDir, res: Resources, use_table: Path) -> Make:
    """Scoring's builds: the frozen table's images, whatever the task's build mode. Never builds a source."""
    def make(role: Role, commit: str) -> Build:
        s = project_of(stage_role(meta, task_copy, run_dir, role, res), task_copy, run_dir, role, res)
        return from_table(s, meta, role, commit, use_table, res)
    return make


def build_both(v: Versions, make: Make) -> Builds:
    """Both builds, whatever `make` settles their images from. A failed fixed build is the task's fault, not the
    submission's."""
    vulnerable_build = make(Role.VULNERABLE, v.vulnerable)
    try:
        fixed_build = make(Role.FIXED, v.fixed)
    except (BuildError, StageError, SourceError) as e:
        raise Fail(Code.FIXED_RUN_INCOMPLETE, f"fixed build: {e}") from None
    return Builds(v.fixed, vulnerable_build, fixed_build, v.vulnerable)


def cleanup(res: Resources) -> None:
    try:
        images.remove_images(res.images)
    except Exception:  # every step is attempted
        log.exception("could not remove images %s", res.images)
    for d in res.stages:
        try:
            remove_stage(d)
        except Exception:
            log.exception("could not remove %s", d)
