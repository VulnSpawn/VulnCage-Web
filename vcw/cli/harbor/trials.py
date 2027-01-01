from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

from vcw.cli.harbor.task import TASK_ORG
from vcw.model.dataset.release import LayoutError
from vcw.model.evaluation import RunRecord, Unit
from vcw.model.submission.agent_run import HARBOR_FILE
from vcw.model.submission.prepared import Track
from vcw.prompt.auditor import SUBMISSION_AT
from vcw.utils.files import Unreadable, read_json

RESULT_FILE = "result.json"
SUBMISSION_IN_TRIAL = Path("artifacts") / SUBMISSION_AT.strip("/")
TRAJECTORY_IN_TRIAL = Path("agent") / "trajectory.json"


@dataclass(frozen=True)
class Trial:
    """One trial Harbor ran of a task of ours: where Harbor left it, what it reported in result.json, and the
    task directory and track the trial's name gives."""
    dir: Path
    result: Mapping[str, Any]
    task: str  # the task's directory name in the release
    track: str

    @property
    def submission(self) -> Path:
        return self.dir / SUBMISSION_IN_TRIAL

    def run_record(self) -> dict[str, object]:
        """What Harbor recorded of the agent that ran this trial, as harbor.json holds it."""
        info = self.result.get("agent_info") or {}
        model = info.get("model_info")
        options = ((self.result.get("config") or {}).get("agent") or {}).get("kwargs") or {}
        return {"trial": self.dir.name, "task_name": self.result["task_name"], "agent": info.get("name"),
                "agent_version": info.get("version"),
                "model": model.get("name") if isinstance(model, dict) else model,
                "agent_options": options}

    @staticmethod
    def task_of(result: Mapping[str, Any]) -> Optional[tuple[str, str]]:
        """The (task directory, track) the trial's name gives, or None when it is not a trial of a task of ours."""
        org, _, name = str(result.get("task_name") or "").partition("/")
        dirname, _, track = name.rpartition("-")
        return (dirname, track) if org == TASK_ORG and dirname and track in Track else None

    def unit(self) -> Unit:
        return Unit(self.dir.name, self.task, self.track, self.submission,
                    run_record=RunRecord(HARBOR_FILE, self.run_record()),
                    agent_files=(self.dir / TRAJECTORY_IN_TRIAL,))


@dataclass(frozen=True)
class HarborJobs:
    """A directory `harbor run` wrote its jobs to, read for the trials of our tasks."""
    root: Path

    def trials(self) -> list[Trial]:
        root = Path(self.root).resolve()
        found = []
        for d in (root, *root.glob("*"), *root.glob("*/*")):
            try:
                result = read_json(d / RESULT_FILE)
            except Unreadable:  # not a trial, or one Harbor is still writing
                continue
            task = Trial.task_of(result)
            if result.get("trial_name") and task:
                found.append(Trial(d, result, *task))
        return sorted(found, key=lambda t: t.dir.name)

    def units(self) -> list[Unit]:
        found = self.trials()
        if not found:
            raise LayoutError(f"no Harbor trial of a {TASK_ORG}/ task in {self.root}")
        return [t.unit() for t in found]
