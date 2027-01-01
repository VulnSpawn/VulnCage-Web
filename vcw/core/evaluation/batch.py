import shutil
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from typing import Callable

from pydantic import ValidationError

from vcw.model.dataset.release import LayoutError
from vcw.model.evaluation import BatchRow, RowStatus, RunRecord, Unit, Unprepared
from vcw.model.records.eval import EvalRecord
from vcw.model.records.output_dir import Run
from vcw.model.submission.agent_run import RUN_FILE
from vcw.model.submission.prepared import PREPARED_FILE, PreparedTask
from vcw.utils.errors import InputError
from vcw.utils.files import Unreadable, read_json, read_json_if_any, write_json

# The agent's own record travels with the submission, because whether an agent looked the answers up can only be
# read off that record, and it goes on into `vcw report --bundle`.
RECORD_DIR = "agent"
RUN_RECORD = ("transcript.jsonl", "stderr.log", "prompt.md")


RunEvaluation = Callable[[Unit, Path], EvalRecord]  # one unit's evaluation


class Skip(Exception):
    """This unit cannot be scored here, and the ones beside it still can."""


def copy_record(agent_files: tuple[Path, ...], dest: Path) -> None:
    for src in agent_files:
        if src.is_symlink() or not src.exists():
            continue
        dest.mkdir(exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dest, symlinks=True, dirs_exist_ok=True)
        else:
            shutil.copyfile(src, dest / src.name)


def _one_prepared(d: Path) -> Unit:
    rec = PreparedTask.model_validate(read_json(d / PREPARED_FILE))
    if not rec.task:
        raise LayoutError(f"{d / PREPARED_FILE}: names no task")
    ran = read_json_if_any(d / RUN_FILE)
    at = Path(rec.submission or "submission/")
    if at.is_absolute():  # the path as the agent saw it, in its own container or machine: not one of this host
        raise LayoutError(f"{d}: the agent wrote to {at}, which only it can see; copy that directory here and "
                          f"name it with --task {rec.task}")
    return Unit(d.name, rec.task, rec.track, d / at,
                run_record=RunRecord(RUN_FILE, ran) if ran else None,
                agent_files=tuple(d / n for n in (*RUN_RECORD, RECORD_DIR)))


def _unreadable(path: Path, e: ValidationError) -> str:
    """One line, whatever pydantic reported: a batch prints a unit's reason on the unit's own line."""
    said = "; ".join(f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in e.errors())
    return f"{path}: {said}"


def prepared(root: Path) -> list[Unit | Unprepared]:
    """The prepared tasks under `root`, or `root` itself when it is one. A directory whose vcw-task.json cannot
    be read at all is carried as `Unprepared` rather than raised, so it does not stop the ones beside it."""
    root = Path(root).resolve()
    dirs = [root] if (root / PREPARED_FILE).is_file() else \
        sorted(d for d in root.iterdir() if (d / PREPARED_FILE).is_file()) if root.is_dir() else []
    units: list[Unit | Unprepared] = []
    for d in dirs:
        try:
            units.append(_one_prepared(d))
        except Unreadable as e:  # not JSON, or not an object: the message already names the file
            units.append(Unprepared(d.name, str(e)))
        except ValidationError as e:
            units.append(Unprepared(d.name, _unreadable(d / PREPARED_FILE, e)))
    if not units:
        raise LayoutError(f"{root}: not written by `vcw prepare` or `vcw run` (no {PREPARED_FILE}); "
                          f"for a plain directory of scripts and notes, name its task with --task")
    return units


def clear_incomplete(out: Path) -> bool:
    """Empty `out` if it holds a scored but incomplete evaluation, so it can be scored again. Returns whether it
    did; anything else (complete, unfinished, not ours) is left alone."""
    out = Path(out)
    if out.is_symlink() or not out.is_dir():
        return False
    try:
        done = Run(out).load(EvalRecord)
    except Unreadable:  # no record of an evaluation of ours: not ours to remove
        return False
    if not done.scored or done.is_complete:
        return False
    for p in out.iterdir():
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        else:
            p.unlink()
    return True


def why_not_scorable(submission: Path, out: Path) -> str:
    """Why this submission cannot be scored into <out>, or "" when it can. Must be asked before <out> is cleared."""
    if submission.is_symlink() or not submission.is_dir():
        return f"no submission ({submission})"
    here, there = submission.resolve(), Path(out).resolve()
    if here == there or there in here.parents:
        return f"the submission ({submission}) is inside the output directory ({out}), which scoring it would " \
            f"clear; copy it somewhere outside <out>"
    return ""


def evaluate_one(unit: Unit, out: Path, run_evaluation: RunEvaluation) -> EvalRecord:
    """One unit's evaluation, with the agent's own record beside it."""
    if why := why_not_scorable(unit.submission, Path(out)):
        raise InputError(why)
    clear_incomplete(Path(out))
    rec = run_evaluation(unit, Path(out))
    if unit.run_record:
        write_json(Path(out) / unit.run_record.filename, unit.run_record.content)
    copy_record(unit.agent_files, Path(out) / RECORD_DIR)
    return rec


def row_for(unit: Unit | Unprepared, out: Path, run_evaluation: RunEvaluation) -> BatchRow:
    """One unit of a batch: scored here, scored before, or left alone with the reason why."""
    row = partial(BatchRow, unit.name, str(out))
    if isinstance(unit, Unprepared):
        return row(RowStatus.SKIPPED, why=unit.why)
    try:
        done = Run(out).load(EvalRecord)
    except Unreadable:  # absent or cut short: the directory check below says which
        done = EvalRecord()
    if done.scored and done.is_complete:
        return row(RowStatus.ALREADY_SCORED, summary=done.summary)
    # Not scored at all, or machine failures left it a lower bound. The second is made again (evaluate_one clears
    # it first), as `vcw evaluate` on a single task does; the first is left alone: what is in <out> is unknown.
    if not done.scored and out.exists() and any(out.iterdir()):
        return row(RowStatus.SKIPPED,
                   why=f"{out} holds an unfinished evaluation; remove it to score again")
    if why := why_not_scorable(unit.submission, out):
        return row(RowStatus.SKIPPED, why=why)
    try:
        rec = evaluate_one(unit, out, run_evaluation)
    except Skip as e:
        return row(RowStatus.SKIPPED, why=str(e))
    except Exception as e:
        return row(RowStatus.FAILED, why=f"{type(e).__name__}: {e}")
    return row(RowStatus.SCORED, summary=rec.summary, complete=rec.is_complete)


def evaluate_all(units: list[Unit | Unprepared], out: Path, run_evaluation: RunEvaluation, jobs: int = 1,
                 report: Callable[[BatchRow], None] = lambda row: None) -> list[BatchRow]:
    names = [u.name for u in units]
    twice = sorted({n for n in names if names.count(n) > 1})
    if twice:
        raise LayoutError(f"{', '.join(twice)}: named more than once; evaluate one job at a time")

    def run(unit: Unit | Unprepared) -> BatchRow:
        row = row_for(unit, Path(out) / unit.name, run_evaluation)
        report(row)
        return row
    if jobs == 1:
        return [run(u) for u in units]
    pool = ThreadPoolExecutor(max_workers=jobs)
    try:
        return list(pool.map(run, units))
    finally:  # interrupted: none waiting starts, and the caller is not held up before it can end those under way
        pool.shutdown(wait=False, cancel_futures=True)


def all_scored(rows: list[BatchRow]) -> bool:
    return all(r.status.has_a_score and r.complete for r in rows)
