import os
from pathlib import Path
from typing import Optional, Sequence

from vcw.cli.auditor.agents import AgentTool
from vcw.cli.auditor.sandbox import AGENT_UID
from vcw.model.dataset.release import Release, Task
from vcw.model.dataset.task_cve import require_advisories
from vcw.model.submission.prepared import PREPARED_FILE, PreparedTask, Track
from vcw.prompt.auditor import SOURCE_ONLY, SRC_AT, SUBMISSION_AT, description, prompt
from vcw.utils.files import empty_dir, write_json


def descriptions(advisories: dict[str, str]) -> list[str]:
    """The task's CVEs as the nvd track lists them to the agent, in CVE order. It is model input: `description`
    is what strips the ids out of an advisory."""
    require_advisories(advisories)
    return [description(advisories[c]) for c in sorted(advisories)]


def agent_prompt(task: Task, track: str, src_at: str = SRC_AT, submission_at: str = SUBMISSION_AT) -> str:
    """What the agent reads, with the source at `src_at` and its output to go to `submission_at`. The nvd track
    also lists the task's CVEs, without their ids."""
    listed: Optional[Sequence[str]] = descriptions(task.advisories()) if track == Track.NVD else None
    return prompt(listed, src_at, submission_at)


def write_task(task: Task, dest: Path, track: str = Track.BASE, repo_cache: Optional[Path] = None,
               src_at: str = "src/", submission_at: str = "submission/") -> Path:
    track = Track.of(track)
    dest = empty_dir(dest)
    task.source_tree(repo_cache, dest / "src")
    (dest / "prompt.md").write_text(agent_prompt(task, track, src_at, submission_at), encoding="utf-8")
    write_json(dest / PREPARED_FILE,
               PreparedTask(task_id=task.task_id, task=task.root.name, track=track,
                            submission=submission_at).to_json())
    return dest


def write_all(release: Release, dest: Path, track: str = Track.BASE, repo_cache: Optional[Path] = None,
              src_at: str = "src/", submission_at: str = "submission/") -> list[Path]:
    dest = empty_dir(dest)
    return [write_task(task, dest / task.root.name, track, repo_cache, src_at, submission_at)
            for task in release.tasks()]


def workspace(task: Task, out: Path, track: str, tool: AgentTool, repo_cache: Optional[Path] = None) -> str:
    """What the agent is given in its container: the source, an empty submission directory, the instruction file
    its subagents read, and the prompt, all writable by the container's own user."""
    work = out / "work"
    work.mkdir()
    task.source_tree(repo_cache, work / "src")
    (work / "submission").mkdir()
    (work / tool.instructions).write_text(SOURCE_ONLY, encoding="utf-8")
    text = agent_prompt(task, track)
    (out / "prompt.md").write_text(text, encoding="utf-8")
    for p in [work, *work.rglob("*")]:
        if p.is_symlink():
            continue
        try:
            os.chown(p, AGENT_UID, AGENT_UID)
        except PermissionError:  # this user may not give files away: let everyone write them instead
            os.chmod(p, p.stat().st_mode | (0o777 if p.is_dir() else 0o666))
    return text
