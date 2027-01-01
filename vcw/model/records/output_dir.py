import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, TypeVar

from pydantic import TypeAdapter, ValidationError

from vcw.model.records.record import Record
from vcw.utils.files import Unreadable, read_json, write_json

RUN_DIR_ENV = "VCW_RUN_DIR"
CONTEXT_FILE = "intermediary.json"
MAP_DIR, BRIEFS_DIR = "map", "briefs"  # what the mapper and the adapters may read: plugin/hooks/confine.py TREES
TRIES_DIR, ADAPT_DIR, LOG_DIR = "tries", "adapt", "intermediary"
SUBMISSION_DIR = "submission"  # the submission as it was handed in, and every fresh copy of it
SRC_DIR = "src"  # the application's source at the task's version: large, and left out of a handed-in bundle
EVAL_FILE = "eval.json"  # the record of the evaluation itself, named in what `vcw report` says of a directory
SCORE_DIR = "score"
PLUGIN_DIR = "plugin"  # the plugin as Claude Code loads it, assembled in the log directory
RUNS_DIR = "runs"  # what the oracle wrote while a PoC ran, under the score or under the try it ran for
# Under a pair's tries directory (`Run.tries`), which the try tool holds and the run does not look into.
STATE_FILE = "state.json"
FINAL_DIR = "final"  # the accepted answer, staged as the scorer will run it
PACKAGE_DIR = "package"  # one staged PoC as the oracle runs it


Kind = TypeVar("Kind", bound=Record)


def attempt_dir(tries: Path, n: int) -> Path:
    """Where the nth try of a pair writes, under the pair's tries directory."""
    return tries / f"try-{n}"


@dataclass(frozen=True)
class Context:
    """What the try server, a process of its own, is told of the run."""
    task: Path
    model: Optional[str]
    use_table: Path  # the frozen images the run's tries and scoring take


@dataclass(frozen=True)
class Run:
    root: Path

    def save(self, record: Record) -> None:
        """The record written to the file it names, which `load` reads it back from."""
        write_json(self.record_file(type(record)), record.to_json())

    def load(self, kind: type[Kind]) -> Kind:
        """The run's record of that kind. Raises `Unreadable`, naming the first bad field, if it has the wrong shape."""
        path = self.record_file(kind)
        try:
            return TypeAdapter(kind).validate_python(read_json(path))
        except ValidationError as e:
            first = e.errors()[0]
            raise Unreadable(f"{path}: {'.'.join(str(p) for p in first['loc']) or 'the record'}: {first['msg']}") \
                from None

    def record_file(self, kind: type[Record]) -> Path:
        """Where a record of that kind is kept: the property it names, which is one of those below."""
        return getattr(self, kind.run_file)

    @property
    def eval_file(self) -> Path:
        """Opened before anything runs, closed with the score."""
        return self.root / EVAL_FILE

    @property
    def config_file(self) -> Path:
        return self.root / "config.yaml"

    @property
    def submission(self) -> Path:
        return self.root / SUBMISSION_DIR

    @property
    def src(self) -> Path:
        return self.root / SRC_DIR

    @property
    def map_dir(self) -> Path:
        return self.root / MAP_DIR

    @property
    def mapper_submission(self) -> Path:
        return self.map_dir / SUBMISSION_DIR

    @property
    def mapper_gt(self) -> Path:
        return self.map_dir / "gt.json"

    @property
    def mapper_src(self) -> Path:
        """A symbolic link to `src`, so the mapper reads the source without a second copy."""
        return self.map_dir / SRC_DIR

    @property
    def mapping_file(self) -> Path:
        return self.map_dir / "mapping.json"

    @property
    def briefs(self) -> Path:
        return self.root / BRIEFS_DIR

    def cve_brief(self, cve: str) -> Path:
        """What an adapter reads of a CVE: its deployment, its reference if the task has one, and its source if
        that was exported. The last two are written only when there is one, so a record says which it was given."""
        return self.briefs / "cve" / cve

    def cve_deployment(self, cve: str) -> Path:
        return self.cve_brief(cve) / "deployment.md"

    def cve_reference(self, cve: str) -> Path:
        return self.cve_brief(cve) / "reference.md"

    def cve_source(self, cve: str) -> Path:
        return self.cve_brief(cve) / "src"

    def poc_brief(self, poc_id: str) -> Path:
        return self.briefs / "poc" / f"{poc_id}.md"

    @property
    def tries_dir(self) -> Path:
        return self.root / TRIES_DIR

    def tries(self, poc_id: str, cve: str) -> Path:
        return self.tries_dir / poc_id / cve

    @property
    def adapt_dir(self) -> Path:
        return self.root / ADAPT_DIR

    @property
    def adapted_submission(self) -> Path:
        """The submission that is scored: each accepted answer in place of its PoC."""
        return self.adapt_dir / SUBMISSION_DIR

    @property
    def adapted_file(self) -> Path:
        return self.adapt_dir / "adapted.json"

    @property
    def logs(self) -> Path:
        return self.root / LOG_DIR

    @property
    def transcript(self) -> Path:
        return self.logs / "transcript.jsonl"

    @property
    def session_errors(self) -> Path:
        return self.logs / "stderr.log"

    @property
    def workflow_file(self) -> Path:
        return self.logs / "workflow.json"

    @property
    def agents_file(self) -> Path:
        return self.logs / "agents.json"

    @property
    def agent_logs(self) -> Path:
        """One transcript per agent of the session, kept beside its row in agents.json."""
        return self.logs / "agents"

    @property
    def score_dir(self) -> Path:
        return self.root / SCORE_DIR

    @property
    def score_file(self) -> Path:
        return self.score_dir / "score.json"

    @property
    def score_runs(self) -> Path:
        return self.score_dir / RUNS_DIR

    def score_package(self, poc_id: str) -> Path:
        return self.score_runs / "packages" / poc_id

    @property
    def score_single(self) -> Path:
        """Where one PoC's verification writes while it is scored."""
        return self.score_runs / "single"

    @property
    def context_file(self) -> Path:
        return self.root / CONTEXT_FILE

    def save_context(self, context: Context) -> None:
        """What the try server, a process of its own, is told of the run."""
        made = {"task": str(context.task), "model": context.model, "use_table": str(context.use_table)}
        self.context_file.write_text(json.dumps(made), encoding="utf-8")

    def load_context(self) -> Context:
        made = json.loads(self.context_file.read_text(encoding="utf-8"))
        return Context(Path(made["task"]), made.get("model"), Path(made["use_table"]))
