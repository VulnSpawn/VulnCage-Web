import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from vcw.cli.auditor import AGENT_TIMEOUT_MIN
from vcw.cli.auditor.agents import tool_named
from vcw.cli.auditor.sandbox import Sandbox, build_image
from vcw.cli.auditor.workspace import workspace
from vcw.model.dataset.release import Release, Task
from vcw.model.submission.agent_run import RUN_FILE, AgentRun
from vcw.model.submission.prepared import PREPARED_FILE, PreparedTask, Track
from vcw.utils.errors import InputError
from vcw.utils.files import empty_dir, read_json, write_json


@dataclass(frozen=True)
class RunOptions:
    """What a run was told, beside which task it is and which tool runs it. Every task of a `vcw run <all>` is
    run with the same one."""
    track: str = Track.BASE
    model: Optional[str] = None
    budget: Optional[float] = None
    timeout_min: int = AGENT_TIMEOUT_MIN


def run_task(task: Task, out: Path, agent: str, options: RunOptions = RunOptions(),
             repo_cache: Optional[Path] = None) -> AgentRun:
    """One run, and the record of it that `vcw evaluate` and `vcw report` read back."""
    track = Track.of(options.track)
    tool = tool_named(agent)
    secret = tool.key_env()
    build_image()
    out = empty_dir(out)
    text = workspace(task, out, track, tool, repo_cache)
    started = time.monotonic()
    with Sandbox.started(out / "work") as sandbox:
        done = sandbox.run(tool.command(text, options.model, options.budget), secret, out, options.timeout_min)
    record = AgentRun(task_id=task.task_id, track=track, agent=agent, agent_version=tool.version,
                      model=options.model, budget_usd=options.budget, timeout_min=options.timeout_min,
                      rc=done.rc, timed_out=done.timed_out,
                      seconds=round(time.monotonic() - started, 1), tag=done.tag,
                      **tool.facts(out / "transcript.jsonl"))
    write_json(out / RUN_FILE, record.to_json())
    write_json(out / PREPARED_FILE, PreparedTask(task_id=task.task_id, task=task.root.name, track=track,
                                                 submission="work/submission").to_json())
    return record


def run_all(release: Release, out: Path, agent: str, options: RunOptions = RunOptions()) -> list[AgentRun]:
    out = Path(out).absolute()
    out.mkdir(parents=True, exist_ok=True)
    records = []
    for task in release.tasks():
        dest = out / task.root.name
        if (dest / RUN_FILE).is_file():
            records.append(AgentRun.model_validate(read_json(dest / RUN_FILE)))
            continue
        if dest.exists():
            raise InputError(f"{dest} holds a run that did not finish; remove it to run the task again")
        records.append(run_task(task, dest, agent, options))
    return records
