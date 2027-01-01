import json
import sys
import threading
from pathlib import Path
from typing import Optional

from vcw.cli.commands import doctor  # the host checks are the doctor's: this command asks it the two below
from vcw.cli.harbor.trials import HarborJobs
from vcw.cli.options import Dataset, settings_for, whole
from vcw.core.evaluation.batch import RunEvaluation, Skip, all_scored, evaluate_all, evaluate_one
from vcw.core.evaluation.batch import prepared as prepared_units
from vcw.core.evaluation.report import tabulate, totals_json
from vcw.model.dataset.release import LayoutError, Release
from vcw.model.evaluation import BatchRow, EvaluationArgs, Unit, Unprepared
from vcw.model.records.eval import EvalRecord
from vcw.model.settings import Settings
from vcw.model.submission.prepared import Track
from vcw.utils.errors import InputError
from vcw.utils.exits import EXIT_HOST, EXIT_INCOMPLETE, EXIT_OK


def evaluate_exit(rec: EvalRecord) -> int:
    """EXIT_INCOMPLETE when machine failures left part of the evaluation unscored, else EXIT_OK."""
    return EXIT_OK if rec.is_complete else EXIT_INCOMPLETE


def _units(submission: Path, task: Optional[str], track: Optional[str],
           harbor: bool) -> list[Unit | Unprepared]:
    """Which submissions this run scores: the one directory --task names, Harbor's trials, or the prepared
    tasks under <submission>."""
    found: list[Unit | Unprepared]
    if task:
        found = [Unit("", str(task), track, submission)]
    elif harbor:  # Harbor's jobs dir, not vcw's layout: read task and PoCs from each trial
        found = list(HarborJobs(submission).units())
    else:
        found = prepared_units(submission)
    return found


def local_scorer(release: Release, cfg: Settings, stop: threading.Event) -> RunEvaluation:
    """How one evaluation is made on this host. `stop` ends those under way."""
    # the oracle behind it: imported only where scoring really happens
    from vcw.core.evaluation.evaluation import Evaluation

    def run_evaluation(unit: Unit, out: Path) -> EvalRecord:
        try:
            found = release.find_task(unit.task)
        except LayoutError as e:
            raise Skip(str(e)) from None
        # the track a prepared directory names is read here, as this one unit is about to be scored, so an
        # unreadable one fails alone (vcw.model.submission.prepared.PreparedTask)
        track = Track.of(unit.track) if unit.track is not None else None
        return Evaluation(EvaluationArgs(release, found, unit.submission, out, cfg, track, stop=stop)).run()
    return run_evaluation


def _single(unit: Unit, out: Path, run_evaluation: RunEvaluation) -> int:
    try:
        rec = evaluate_one(unit, out, run_evaluation)
    except Skip as e:
        raise LayoutError(str(e)) from None
    s = rec.summary
    assert s is not None  # an evaluation that reaches no score raises instead of returning a record without one
    print(f"{rec.task_id}: {rec.pocs} PoCs, {rec.mapped} mapped\n"
          f"solved {s.score} of {s.total} CVEs\n{out}")
    for why in rec.incomplete or ():
        print(f"incomplete: {why}; the score is a lower bound, run it again", file=sys.stderr)
    return evaluate_exit(rec)


def _several(units: list[Unit | Unprepared], out: Path, run_evaluation: RunEvaluation, jobs: int) -> int:
    def show(r: BatchRow) -> None:
        detail = f"solved {r.summary.score} of {r.summary.total} CVEs" if r.summary is not None else r.why
        print(f"{r.name:<32} {r.status:<15} {detail}", flush=True)
    rows = evaluate_all(units, out, run_evaluation, jobs, report=show)
    scored = [r.out for r in rows if r.summary is not None]
    if scored:
        print(f"\nnext: vcw report {' '.join(scored)}")
    return EXIT_OK if all_scored(rows) else EXIT_INCOMPLETE


def evaluate(dataset: Dataset, submission: Path, out: Path, task: Optional[str] = None,
             track: Optional[str] = None, harbor: bool = False, jobs: int = 1, config: Optional[str] = None,
             concurrency: Optional[int] = None) -> int:
    """`vcw evaluate` itself: which submissions are scored, where each is scored, and what it came to."""
    if task and harbor:
        raise InputError("--task and --harbor exclude each other")
    units = _units(submission, task, track, harbor)
    one = units[0] if len(units) == 1 and not harbor else None  # the one submission a run scores by itself
    if isinstance(one, Unprepared):
        raise LayoutError(one.why)  # nothing beside it to score: the one directory named is bad input
    stop = threading.Event()
    release = dataset.open()
    if one is not None:
        release.find_task(one.task)  # an unknown task is bad input, whatever this host can do
    cfg = settings_for(config, concurrency)
    doctor.require_images(release)
    if not doctor.host_can_score():
        return EXIT_HOST
    run_evaluation = local_scorer(release, cfg, stop)
    try:
        if one is not None:
            return _single(one, out, run_evaluation)
        return _several(units, out, run_evaluation, whole("--jobs", jobs))
    finally:  # interrupted with several under way: the ones in other threads end too
        stop.set()


def report(outs: tuple[str, ...], bundle: Optional[Path], as_json: bool) -> int:
    """`vcw report` itself: the table on standard output, and where the bundle went on standard error."""
    if not outs:
        raise InputError("name at least one output directory of `vcw evaluate`")
    text, totals = tabulate([Path(str(o)) for o in outs], bundle)
    print(json.dumps(totals_json(totals), indent=1) if as_json else text.rstrip())
    if bundle:
        print(f"\nbundle: {bundle}", file=sys.stderr)
    return EXIT_OK
