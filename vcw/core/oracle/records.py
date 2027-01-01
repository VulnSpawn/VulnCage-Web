from dataclasses import asdict, dataclass, fields
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Mapping, NamedTuple, Optional

from vcw.utils.errors import INFRA, NO_RETRY, Code, CodedError

if TYPE_CHECKING:
    from vcw.core.oracle.deployment.entry import EntryInfo
    from vcw.core.oracle.sandbox.runner import SandboxRun

BLIND_SETTLE_S = 10  # the least wait after the script for a blind request that arrives late (async jobs)
SERVICE_MEMORY = "16g"  # a runaway service is OOM-killed alone instead of exhausting the shared host
Op = Literal["modify", "create", "delete"]


class EnvFailure(CodedError, RuntimeError):
    """The deployment could not be brought to the point of a judgement."""


@dataclass(frozen=True)
class Timeouts:
    up: float = 600
    init: float = 900
    step: float = 120
    script: float = 600


@dataclass(frozen=True)
class Soundness:
    """Why "no effect" on the fixed build can be believed. Each condition is None where it does not apply; any
    False makes the run fixed_run_incomplete."""
    app_healthy: Optional[bool] = None
    liveness: Optional[bool] = None
    reads_known: Optional[bool] = None
    receiver_alive: Optional[bool] = None
    session_ran: Optional[bool] = None
    canary_held: Optional[bool] = None
    parts: tuple[bool, ...] = ()

    def holds(self) -> bool:
        return all(getattr(self, f.name) is not False for f in fields(self) if f.name != "parts") and all(self.parts)


@dataclass(frozen=True)
class Judgement:
    effect: bool
    sound: bool  # vulnerable build: True unless the evidence says otherwise; fixed build: Soundness.holds()
    how: str
    hit: Optional[Mapping[str, object]] = None  # the request or change that counts, not yet redacted
    op: Optional[Op] = None  # for AnyOf's reference rule
    before: str = "n/a"  # observation states of what was judged, never their text
    after: str = "n/a"
    liveness_ok: Optional[bool] = None
    parts: tuple["Judgement", ...] = ()


@dataclass(frozen=True)
class Session:
    """What a trigger did after the script. `judgement`: a trigger that had the evidence judged as it went (a
    victim's pages, one by one). `record` goes into result.json, its strings redacted ({"victims": (...)})."""
    judgement: Optional[Judgement] = None
    record: Optional[Mapping[str, object]] = None


ENTRY_SILENT = "silent before the script; not compared"


@dataclass(frozen=True)
class RunResult:
    """One script on one build, with every planted value and password redacted."""
    fixed: bool
    entry_info: "EntryInfo"
    script: "SandboxRun"
    judgement: Judgement
    health_ok: bool
    outs: Mapping[str, str]
    location: str
    secret_digest: Optional[str] = None
    healthcheck: str = ""
    detail: Optional[Mapping[str, object]] = None
    entry_silent: bool = False  # fixed build: the entry did not answer before the script, so it was not compared

    def on_disk(self) -> dict:
        """result.json: its field names never change."""
        j = self.judgement
        return {"fixed": self.fixed, "target": asdict(self.entry_info), "outs": dict(self.outs),
                "sandbox": asdict(self.script), "before": j.before, "after": j.after, "health_ok": self.health_ok,
                "liveness_ok": j.liveness_ok, "location": self.location, "effect": j.effect, "established": j.sound,
                "how": j.how, "hit": j.hit, "secret_digest": self.secret_digest, "healthcheck": self.healthcheck,
                "victims": (), **({"entry_probe": ENTRY_SILENT} if self.entry_silent else {}), **(self.detail or {})}


class Outcome(StrEnum):
    """What a verdict says of a script. A verdict over both builds is PASS or FAIL; ERROR is scoring's own, for a
    run that raised where nothing else caught it. A `str` enum, so a record on disk reads and writes as before."""
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"


class Failure(NamedTuple):
    """Why a script is not credited: the code a verdict carries, and the words beside it."""
    code: Code
    detail: str


def is_pass(outcome: str, code: str) -> bool:
    # read as strings, because a record of the shape `compare_builds` fills may carry a code of its own
    return outcome == Outcome.PASS and code == Code.PASSED


def is_infra(code: str) -> bool:
    return code in INFRA


def is_retryable(code: str) -> bool:
    """A machine failure a rerun could clear. An absent image stays absent and a fault in this package recurs, so
    those are reported after one run instead of costing two more differentials."""
    return is_infra(code) and code not in NO_RETRY


@dataclass(frozen=True)
class Verdict:
    outcome: Outcome
    code: Code
    detail: str
    run_dir: Optional[Path] = None
    vulnerable: Optional[RunResult] = None
    fixed: Optional[RunResult] = None

    @property
    def passed(self) -> bool:
        return is_pass(self.outcome, self.code)


INFRA_RETRIES = 2
SINGLE_TIMEOUTS = Timeouts(up=1200, init=1800, step=180, script=900)  # seconds; generous, as on a loaded host
