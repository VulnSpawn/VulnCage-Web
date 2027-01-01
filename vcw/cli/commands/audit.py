from pathlib import Path
from typing import Optional

from vcw.cli import ALL, BASE
from vcw.cli.auditor import AGENT_TIMEOUT_MIN
from vcw.cli.auditor.run import RunOptions, run_all, run_task
from vcw.cli.auditor.workspace import write_all, write_task
from vcw.cli.harbor.task import TaskWriter
from vcw.cli.harbor.verifier import Verifier
from vcw.cli.options import Dataset, whole
from vcw.model.submission.prepared import Track
from vcw.utils.exits import EXIT_INCOMPLETE, EXIT_OK
from vcw.utils.settings import get_settings


def prepare(dataset: Dataset, task: str, dest: Path, track: str, src_at: str, submission_at: str) -> int:
    Track.of(track)  # before the release is opened: a track that does not exist is the first thing to say
    release = dataset.open()
    if task == ALL:
        made = write_all(release, dest, track, src_at=src_at, submission_at=submission_at)
        print(f"{len(made)} tasks ({track}) in {dest.absolute()}, each with src and prompt.md\n"
              f"next: run your agent on each; then\n  vcw evaluate {dest} <out> --jobs <tasks at once>")
        return EXIT_OK
    found = release.find_task(task)
    out = write_task(found, dest, track, src_at=src_at, submission_at=submission_at)
    print(f"{found.task_id} ({track}): {out}/src and {out}/prompt.md\n"
          f"next: run your agent on prompt.md with the source at {src_at}; it writes <id>.py|sh and <id>.md "
          f"into {submission_at}. Then\n  vcw evaluate {out} <out>")
    return EXIT_OK


def run(dataset: Dataset, task: str, dest: Path, agent: str, track: str = BASE,
        model: Optional[str] = None, budget: Optional[float] = None, timeout_min: int = AGENT_TIMEOUT_MIN) -> int:
    """`vcw run` itself: one task or every task, and what each run came to."""
    Track.of(track)  # before the release is opened: a track that does not exist is the first thing to say
    release = dataset.open()
    options = RunOptions(track, model, budget, whole("--timeout_min", timeout_min))
    records = run_all(release, dest, agent, options) if task == ALL else \
        [run_task(release.find_task(task), dest, agent, options)]
    for r in records:
        print(f"{r.task_id:<34} {r.agent} {r.agent_version}  {r.ended}  {r.seconds}s")
    print(f"next: vcw evaluate {dest} <out>")
    return EXIT_OK if all(r.rc == 0 for r in records) else EXIT_INCOMPLETE


def harbor(dataset: Dataset, task: str, dest: Path, track: str = BASE,
           timeout_min: int = AGENT_TIMEOUT_MIN, open_network: bool = False, no_scoring: bool = False) -> int:
    Track.of(track)  # before the release is opened: a track that does not exist is the first thing to say
    release = dataset.open()
    cfg = get_settings()
    writer = TaskWriter(track, blocking=not open_network, timeout_min=whole("--timeout_min", timeout_min),
                        scoring=not no_scoring, settings=cfg)
    if task == ALL:
        made = writer.write_all(release, dest)
        out, what = dest.absolute(), f"{len(made)} tasks"
    else:
        found = release.find_task(task)
        out, what = writer.write(found, dest), found.task_id
    network = "open" if open_network else "blocking the app's repository, vulnerability databases and search"
    then = ("then: vcw evaluate <jobs> <out> --harbor" if no_scoring else
            "      Harbor scores the trial itself, with the model and roles of your settings as they are now; its "
            "reward is the score\n      the verifier reads these from the shell of `harbor run`, when set: "
            + " ".join(Verifier.passed_env(cfg)))
    print(f"{what} ({track}): {out} (network: {network})\n"
          f"next: harbor run -p {out} -a <agent> -m <model> -e docker --jobs-dir <jobs>\n"
          f"      (switch the agent's own web search off, e.g. --ak disable_web_search=true)\n{then}")
    return EXIT_OK
