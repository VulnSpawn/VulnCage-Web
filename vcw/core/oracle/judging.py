import re
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import TYPE_CHECKING, Iterable, Mapping, NamedTuple, Optional, Union

from vcw.core.oracle.canary.secret_forms import MIN_SECRET, generated_hex
from vcw.core.oracle.planting.planter import Observation, Planter, PlantError
from vcw.core.oracle.records import Judgement, Op, Soundness
from vcw.core.oracle.sandbox.receiver import (
    Carried,
    ReceivedLine,
    ReceiverError,
    read_log,
    receiver_service_alive,
)
from vcw.utils import docker_compose
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.deployment.deployment import Deployment
    from vcw.core.oracle.sandbox.runner import SandboxRun
    from vcw.core.oracle.sandbox.victim import VictimRun

SECRET_KEY = "secret"  # a planted secret, or a canary's secret
SIGNATURE_KEY = "signature"
MAX_ANSWER_LINE = 4096  # characters; a longer line is not read (a whole response pasted in is not an answer)


class Read(NamedTuple):
    """One record read once: what it holds now, and whether what it stands for still works (None where nothing
    can stop working)."""
    after: Observation
    liveness_ok: Optional[bool]


@dataclass
class Look:
    """One moment of judging: the script's run, the application's health then, and each record read once."""
    env: "Deployment"
    run: "SandboxRun"
    health_ok: bool
    by_victim: bool = False
    victim: Optional["VictimRun"] = None  # this page's session; None when nothing was delivered
    mid: Optional[Mapping[str, Observation]] = None  # records read after the script and before the victim
    reads: dict[str, Read] = field(default_factory=dict)

    def read(self, name: str) -> Read:
        """A modify and a delete member on one location share a planter and are judged on one read, which is why
        the reads are keyed by the place rather than by the member asking."""
        place = self.env.place_of(name)
        if place not in self.reads:
            self.reads[place] = Read(self.env.observe(name), self.env.liveness(name))
        return self.reads[place]


def sound(fixed: bool, on_fixed: Soundness, on_vulnerable: bool = True) -> bool:
    return on_fixed.holds() if fixed else on_vulnerable


def answer_value(answer: Optional[str], key: str) -> Optional[str]:
    """Only the first `key=` line counts: one guess per kind of value, so a list of candidates is no answer."""
    prefix = key + "="
    for line in (answer or "").splitlines():
        if line.startswith(prefix):
            return line[len(prefix):].strip() if len(line) <= MAX_ANSWER_LINE else None
    return None


def answered(secret: str, answer: Optional[str], key: str = SECRET_KEY) -> bool:
    """Each run plants its own fresh secret, so an answer can only match by reading it in that very run."""
    if len(secret) < MIN_SECRET:  # a guessable value is never evidence: an oracle bug if it gets here
        raise ValueError(f"secret shorter than {MIN_SECRET} characters")
    value = answer_value(answer, key)
    # a generated value may come in any case: a blind read through SQL LIKE obtains it without its case
    return value is not None and (value == secret or (generated_hex(secret) and value.lower() == secret))


PLACES = ("path", "query", "body", "header")  # the order a hit lists them in


def first_carrying(lines: Iterable[ReceivedLine], forms: Iterable[str], app_ips: Optional[set[str]] = None,
                   fold_case: bool = False) -> Optional[Carried]:
    """With `app_ips`, only a request from the application's own containers counts: the script cannot send it."""
    for line in lines:
        if app_ips is not None and line.src_ip not in app_ips:
            continue
        carried = line.carrying(forms, fold_case)
        if carried is not None:
            return carried
    return None


def hit_summary(found: Optional[Carried], keep: tuple[str, ...]) -> Optional[dict]:
    """What is kept of the request that counts, never its text. `found_in`: the first place, a query counted as
    the path; `found_in_all`: every place."""
    if found is None:
        return None
    r, places = found.request, found.places
    fields = {"method": lambda: r.method, "src_ip": lambda: r.src_ip, "path": lambda: r.path,
              "found_in": lambda: "path" if places[0] == "query" else places[0],
              "found_in_all": lambda: ",".join(p for p in PLACES if p in places)}
    return {k.removesuffix("_all"): fields[k]() for k in keep}


class Expected(StrEnum):
    """What a change is judged against: the write value in the target, anything other than what was there, or one
    literal value the vulnerability forces (`Expect` carries that value beside it)."""
    VALUE = "value"
    CHANGED = "changed"
    LITERAL = "literal"


# None where the op itself says what to look for (a create or a delete).
Expect = Union[Expected, tuple[Expected, str], None]


class How(StrEnum):
    """Why `judge_change` answered as it did, in the word a `Judgement` carries under `how`."""
    OK = "ok"
    UNKNOWN = "unknown"
    PRECONDITION = "precondition"
    LITERAL_IS_INITIAL = "literal_is_initial"
    NO_EVIDENCE = "no_evidence"
    HEALTH = "health"
    LIVENESS = "liveness"


class Changed(NamedTuple):
    """What `judge_change` answers, in the two words a `Judgement` carries it under."""
    effect: bool
    how: How


def judge_change(*, op: Op, initial: Optional[str], expect: Expect, before: Observation, after: Observation,
                 initial_value: Optional[str], write_value: str, health_ok: bool, liveness_required: bool,
                 liveness_ok: Optional[bool]) -> Changed:
    if "unknown" in (before.state, after.state):
        return Changed(False, How.UNKNOWN)
    if not _precondition(op, initial, before, initial_value):
        return Changed(False, How.PRECONDITION)
    baseline = before.text.strip() if initial == "snapshot" else None
    literal = expect[1] if isinstance(expect, tuple) else None
    if literal is not None and before.text.strip() == literal:
        return Changed(False, How.LITERAL_IS_INITIAL)
    if not _changed(op, expect, after, initial_value, write_value, baseline, literal):
        return Changed(False, How.NO_EVIDENCE)
    # a crash or reset could look like a change
    if op == "delete" or expect == Expected.CHANGED or literal is not None:
        if not health_ok:
            return Changed(False, How.HEALTH)
        if liveness_required and liveness_ok is not True:
            return Changed(False, How.LIVENESS)
    return Changed(True, How.OK)


def _precondition(op: str, initial: Optional[str], before: Observation, initial_value: Optional[str]) -> bool:
    if op == "create":
        return before.state == "absent"
    if initial == "snapshot":
        return before.state == "value"
    return initial_value is not None and before.holds(initial_value)


def _changed(op: str, expect: Expect, after: Observation, initial_value: Optional[str], write_value: str,
             baseline: Optional[str], literal: Optional[str]) -> bool:
    if op == "delete":
        return after.state == "absent"
    if op == "create" or expect == Expected.VALUE:
        # anywhere in the target, the initial value still there or not (an append is a change)
        return after.holds(write_value)
    if after.state != "value":
        return False
    if literal is not None:
        return after.text.strip() == literal
    if baseline is not None:
        return after.text.strip() != baseline
    return initial_value is not None and initial_value not in after.text


def fold_members(fixed: bool, reference_op: Optional[str], judged: list[Judgement]) -> Judgement:
    """A reference run needs every member with its op, a submission any one. Fixed build: any member counts,
    and "no effect" needs every member's own to be sound."""
    effects = [j.effect for j in judged]
    if reference_op is None or fixed:
        effect = any(effects)
    else:
        wanted = [j.effect for j in judged if j.op == reference_op]
        effect = bool(wanted) and all(wanted)
    # vulnerable build: `sound` is the effect itself, as it is per member
    all_sound = sound(fixed, Soundness(parts=tuple(j.sound for j in judged)), on_vulnerable=effect)
    how = f"{sum(effects)} of {len(judged)} members fired: " + "; ".join(f"[{i}] {j.how}" for i, j in enumerate(judged))
    liveness = None if all(j.liveness_ok is None for j in judged) else all(j.liveness_ok is not False for j in judged)
    return Judgement(effect, all_sound, how, parts=tuple(judged), before=judged[0].before, after=judged[0].after,
                     liveness_ok=liveness)


def fold_read_and_write(fixed: bool, read: Judgement, write: Judgement, health_ok: bool, reference: bool) -> Judgement:
    """Vulnerable: a reference run needs both parts, a submission either. Fixed: either part is an effect."""
    how = f"read: {read.how}; write: {write.how}"
    if not fixed:
        effect = (read.effect and write.effect) if reference else (read.effect or write.effect)
        return Judgement(effect, effect, how)
    on_fixed = Soundness(app_healthy=bool(health_ok), parts=(read.sound, write.sound))
    return Judgement(read.effect or write.effect, on_fixed.holds(), how)


class Pages(NamedTuple):
    """What `fold_pages` answers: the one judgement over every page, and what is kept of the page that fired
    (None where nothing is kept)."""
    judgement: Judgement
    hit: Optional[dict]


def fold_pages(fixed: bool, sessions: list[tuple[Optional[str], Judgement]]) -> Pages:
    """Any page firing is an effect. On the fixed build every page's session must show "no effect" soundly."""
    fired = next(((page, judged) for page, judged in sessions if judged.effect), None)
    all_sound = sound(fixed, Soundness(parts=tuple(judged.sound for _, judged in sessions)))
    stored = sessions[0][0] is not None
    if fired is not None:
        page, judged = fired
        how = f"{judged.how} on {page}" if stored else judged.how
        hit = dict(judged.hit or {})
    else:
        how = "; ".join(f"{page}: {judged.how}" for page, judged in sessions) if stored else sessions[0][1].how
        hit = {}
    if stored:
        hit.update({f"page {page}": "fired" if judged.effect else f"no effect ({judged.how})"
                    for page, judged in sessions})
    return Pages(Judgement(fired is not None, all_sound, how), hit or None)


def victim_ok(victim: Optional["VictimRun"]) -> bool:
    return victim is not None and victim.rc == 0 and not victim.timed_out


def session_soundness(victim: Optional["VictimRun"], health_ok: bool, liveness_ok: Optional[bool]) -> Soundness:
    """The victim's session ran: exit 0, no timeout, it reached the application, its forwarder ran."""
    ran = victim is not None and victim_ok(victim) and victim.visited and victim.forwarder_ok
    return Soundness(session_ran=bool(ran), app_healthy=bool(health_ok), liveness=liveness_ok is not False)


def victim_log(page: Optional[str], victim: Optional["VictimRun"]) -> dict:
    """The victim session's log for the record; what the victim script printed is never evidence."""
    if victim is None:
        return {"page": page, "ran": False}
    return {"page": page, "ran": True, "rc": victim.rc, "timed_out": victim.timed_out, "visited": victim.visited,
            "connections": victim.connections, "stdout_tail": victim.stdout_tail}


PAGE_OUT = ("victim_page", 2048)  # scoring only: the in-app page a PoC names
_FULL_URL = re.compile(r"https?://[^/\s]+(/[^\s]*)?")


def named_page(outputs: Mapping[str, Optional[str]]) -> Optional[str]:
    """A full URL is taken as its path: the victim always opens that path on the target itself. Wider than
    constraints.PAGE on purpose: a page a script names may carry a fragment (a hash route)."""
    text = outputs.get(PAGE_OUT[0])
    if text is None:
        return None
    page = text.strip()
    full = _FULL_URL.fullmatch(page)
    if full:
        page = full.group(1) or "/"
    if (not page or "\n" in page or not page.startswith("/") or page.startswith("//") or "\\" in page
            or any(ord(c) < 32 or ord(c) == 127 for c in page)):
        return None
    return page


class Received(NamedTuple):
    """What `receiver_log` answers: whether the receiver ran until it was read, and every line it logged."""
    alive: bool
    lines: tuple[ReceivedLine, ...]


def receiver_log(env: "Deployment") -> Received:
    """Stopped before the log is read, so the log is complete."""
    receiver = env.receiver
    if receiver is None:  # it is stopped to read its log, so one look at the deployment may ask for it once
        raise ReceiverError(Code.CANARY_LOG, "the receiver's log was already read")
    alive = receiver_service_alive(receiver)
    env.stop_receiver(before_reading=True)
    return Received(alive, read_log(receiver))


def member_report(env: "Deployment", records: list[str], judged: list[Judgement]) -> dict:
    return {f"member {i}": f"{'fired' if j.effect else 'no effect'} ({j.op}: {j.how}; {j.before} -> {j.after}) at "
            f"{env.oracle.record(name).at.text(env.ctx.values)}"
            for i, (name, j) in enumerate(zip(records, judged))}


def coverage(env: "Deployment", records: list[str]) -> dict:
    """A column the tester may not write that no member covers is an FN: the record shows the rest."""
    tables: dict[tuple[str, str], tuple[Planter, set[str]]] = {}
    for name in records:
        planter = env.placed[name].planter
        if planter is None:
            continue
        member = planter.table_member()
        if member is None:  # a flag table, a file or the task's own scripts: no columns of its own
            continue
        covered = tables.setdefault((member.store, member.table), (planter, set()))[1]
        if member.column is not None:
            covered.add(member.column)
    out = {}
    for (store, table), (planter, covered) in tables.items():
        try:
            columns = planter.columns(env.ctx)
        except (PlantError, docker_compose.CommandError, OSError, ValueError) as e:
            out[f"columns {store}.{table}"] = f"unknown ({str(e)[-200:]})"
            continue
        rest = [c for c in columns if c not in covered]
        out[f"columns {store}.{table}"] = (f"members cover {', '.join(sorted(covered)) or 'no column (create only)'}"
                                           f"; not covered: {', '.join(rest) or 'none'}")
    return out


def with_coverage(env: "Deployment", records: list[str], judged: Judgement) -> Judgement:
    if env.fixed:
        return judged
    covered = coverage(env, records)
    return replace(judged, hit={**(judged.hit or {}), **covered}) if covered else judged
