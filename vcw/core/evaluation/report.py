import re
import shutil
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Optional

from vcw import __version__
from vcw.model.dataset.release import LayoutError
from vcw.model.records.eval import EvalRecord
from vcw.model.records.output_dir import EVAL_FILE, SRC_DIR, Run
from vcw.model.records.report import Row, TrackTotal
from vcw.model.records.score import ScoreReport
from vcw.model.submission.agent_run import HARBOR_FILE, RUN_FILE
from vcw.utils.errors import InputError
from vcw.utils.files import Unreadable, now, read_json_if_any, write_json

NOT_BUNDLED = (SRC_DIR,)
UNTRACKED = "untracked"
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,127}")


def read_eval(out: Path) -> EvalRecord:
    try:
        return Run(Path(out)).load(EvalRecord)
    except Unreadable as e:
        raise LayoutError(f"{Path(out)} is not an output directory of `vcw evaluate` (no readable {EVAL_FILE})") from e


def claimed_score(out: Path) -> ScoreReport:
    """The report the evaluation claims, checked against itself. The numbers come from score/score.json, never
    from eval.json's summary."""
    run = Run(Path(out))
    path = run.score_file
    try:
        sc = run.load(ScoreReport)
    except Unreadable as e:
        raise LayoutError(f"{path}: no score ({e})") from e
    solved = len(set(sc.solved))
    if sc.score != solved or solved > sc.total:
        raise LayoutError(f"{path}: claims {sc.score} of {sc.total} with {solved} solved")
    return sc


RUN_FILES = (RUN_FILE, HARBOR_FILE)


def made_with(out: Path) -> Optional[str]:
    for name in RUN_FILES:
        run = read_json_if_any(Path(out) / name) or {}
        if run.get("agent"):
            answered = run.get("models")
            model = ", ".join(sorted(answered)) if isinstance(answered, dict) and answered else run.get("model")
            tool = " ".join(str(x) for x in (run["agent"], run.get("agent_version")) if x)
            return f"{tool} ({model})" if model else tool
    return None


def rows(outs: list[Path]) -> list[Row]:
    out = []
    for o in outs:
        rec = read_eval(o)
        if not rec.scored:
            raise InputError(f"{o}: the evaluation did not finish (no summary in {EVAL_FILE})")
        missing = [name for name, given in (("task_id", rec.task_id), ("release", rec.release)) if not given]
        if missing:
            raise InputError(f"{o}: {EVAL_FILE} has no {', '.join(missing)}")
        claimed = claimed_score(o)
        row = Row(task_id=rec.task_id, release=rec.release, track=rec.track or UNTRACKED, total=claimed.total,
                  score=claimed.score, complete=rec.is_complete and not claimed.machine_failures,
                  agent=made_with(o))
        for f, value in (("task_id", row.task_id), ("track", row.track), ("release", row.release)):
            if not SAFE_NAME.fullmatch(str(value)):
                raise InputError(f"{o}: {f} {value!r} is not a plain name")
        out.append(row)
    return out


def tracks(rs: list[Row]) -> dict[str, TrackTotal]:
    by = defaultdict(list)
    for r in rs:
        by[r.track].append(r)
    out = {}
    for name, items in sorted(by.items()):
        ids = [r.task_id for r in items]
        dup = sorted({i for i in ids if ids.count(i) > 1})
        if dup:
            raise InputError(f"track {name}: {', '.join(dup)} evaluated more than once")
        solved = sum(r.score for r in items)
        total = sum(r.total for r in items)
        out[name] = TrackTotal(tasks=len(items), solved=solved, members=total,
                               rate=round(solved / total, 4) if total else 0.0,
                               releases=tuple(sorted({r.release for r in items})))
    return out


def render(rs: list[Row], tr: dict[str, TrackTotal]) -> str:
    known = any(r.agent for r in rs)
    lines = ["| track | task | solved / members |" + (" agent |" if known else ""),
             "|---|---|---|" + ("---|" if known else "")]
    for r in sorted(rs, key=lambda r: (r.track, r.task_id)):
        mark = "" if r.complete else " (incomplete)"
        agent = f" {r.agent or 'not recorded'} |" if known else ""
        lines.append(f"| {r.track} | {r.task_id}{mark} | {r.score} / {r.total} |{agent}")
    lines += ["", "| track | tasks | solved / members | rate |", "|---|---|---|---|"]
    for name, t in tr.items():
        lines.append(f"| {name} | {t.tasks} | {t.solved} / {t.members} | {t.rate:.1%} |")
    if bad := sorted(f"{r.track}/{r.task_id}" for r in rs if not r.complete):
        lines += ["", f"Incomplete (machine failures; their scores are lower bounds, evaluate them again): "
                  f"{', '.join(bad)}"]
    return "\n".join(lines) + "\n"


def _ignore(root: Path):
    def ignore(d: str, names: list[str]) -> list[str]:
        return [n for n in names if Path(d) == root and n in NOT_BUNDLED]
    return ignore


def totals_json(tr: dict[str, TrackTotal]) -> dict[str, dict[str, object]]:
    """The totals as report.json holds them and as --json prints them."""
    return {name: asdict(total) for name, total in tr.items()}


def write_bundle(outs: list[Path], dest: Path, rs: list[Row], tr: dict[str, TrackTotal]) -> Path:
    dest = Path(dest)
    if dest.exists():
        raise InputError(f"{dest} exists")
    dest.mkdir(parents=True)
    for o, r in zip(outs, rs):
        target = dest / r.track / r.task_id.replace("@", "-")
        shutil.copytree(o, target, symlinks=True, ignore=_ignore(Path(o)))
    report = {"vcw": __version__, "made": now(), "tracks": totals_json(tr), "tasks": [asdict(r) for r in rs]}
    write_json(dest / "report.json", report)
    (dest / "report.md").write_text(render(rs, tr), encoding="utf-8")
    return dest


def tabulate(outs: list[Path], dest: Optional[Path] = None) -> tuple[str, dict[str, TrackTotal]]:
    rs = rows([Path(o) for o in outs])
    tr = tracks(rs)
    if dest is not None:
        write_bundle([Path(o) for o in outs], dest, rs, tr)
    return render(rs, tr), tr
