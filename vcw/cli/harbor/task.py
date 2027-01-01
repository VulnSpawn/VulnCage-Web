from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from vcw.cli.auditor import AGENT_TIMEOUT_MIN
from vcw.cli.auditor.workspace import agent_prompt
from vcw.cli.harbor import TEMPLATE
from vcw.cli.harbor.environment import AGENT_USER, CA_BUNDLE, CA_CERT, CPUS, MEMORY_MB, PROXY_IP, WORK_AT, AgentEnvironment
from vcw.cli.harbor.verifier import TASK_SETTINGS, VERIFIER_TIMEOUT_MIN, Verifier
from vcw.model.dataset.release import USE_FILE, Release, Task, task_dirname
from vcw.model.submission.prepared import Track
from vcw.prompt.auditor import SRC_AT, SUBMISSION_AT
from vcw.utils.files import empty_dir
from vcw.model.settings import Settings
from vcw.utils.settings import CLAUDE_CODE, ENV_OF, USER_ENV, get_settings

TASK_ORG = "vcw"  # the task's name in Harbor is vcw/<app>-<commit>-<track>; trials.py reads it back


@dataclass(frozen=True)
class TaskWriter:
    """The options of one `vcw harbor` call. `write` writes one task, `write_all` every task of a release."""
    track: str = Track.BASE
    blocking: bool = True
    timeout_min: int = AGENT_TIMEOUT_MIN
    scoring: bool = True
    repo_cache: Optional[Path] = None
    settings: Settings = field(default_factory=get_settings)

    def __post_init__(self) -> None:
        object.__setattr__(self, "track", Track.of(self.track))  # checked once, here, not at every use

    def write_all(self, release: Release, dest: Path) -> list[Path]:
        dest = empty_dir(dest)
        return [self.write(task, dest / task.root.name) for task in release.tasks()]

    def name_of(self, task: Task) -> str:
        return f"{task_dirname(task.app, task.base_commit)}-{self.track}"

    def write(self, task: Task, dest: Path) -> Path:
        release = Release(task.root.parents[1])
        verifier = Verifier(release, task, self.settings, self.scoring)  # reads the image table: before anything is written
        environment = AgentEnvironment(task, self.blocking, self.repo_cache)
        environment.check()
        dest = empty_dir(dest)
        context = self._context(task, release, verifier)
        environment.write(dest / "environment", context)
        (dest / "instruction.md").write_text(agent_prompt(task, self.track, SRC_AT, SUBMISSION_AT),
                                             encoding="utf-8")
        TEMPLATE.render("task.toml", dest / "task.toml", context)
        verifier.write(dest / "tests", context)
        return dest

    def _context(self, task: Task, release: Release, verifier: Verifier) -> dict[str, Any]:
        return {
            "org": TASK_ORG, "name": self.name_of(task), "app": task.app, "base12": task.base_commit[:12],
            "task_id": task.task_id, "task_release": task.release, "release": release.name, "task": task.root.name,
            "track": self.track, "blocking": self.blocking, "scoring": self.scoring,
            "submission": SUBMISSION_AT.rstrip("/"), "user": AGENT_USER, "work": WORK_AT, "cpus": CPUS,
            "memory_mb": MEMORY_MB, "agent_timeout_sec": float(self.timeout_min * 60),
            "verifier_timeout_sec": float(VERIFIER_TIMEOUT_MIN * 60),
            "passed_env": verifier.env_names(), "proxy_ip": PROXY_IP,
            "ca_cert": CA_CERT, "ca_bundle": CA_BUNDLE, "claude_code": CLAUDE_CODE, "use_file": USE_FILE,
            "repo_cache_var": ENV_OF["repo_cache"], "data_var": ENV_OF["data"], "settings_var": USER_ENV,
            "settings_file": TASK_SETTINGS}
