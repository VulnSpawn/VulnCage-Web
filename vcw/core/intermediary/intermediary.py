import dataclasses
import io
import logging
import re
import shutil
import tokenize
from functools import cached_property
from pathlib import Path
from typing import Optional

from pydantic import TypeAdapter, ValidationError

from vcw.core.intermediary.poc.package import fresh_copy, package_poc, undeclared, write_adapted_poc
from vcw.core.intermediary.session import run_session, session_provider, used_files, workflow_args, write_briefs
from vcw.core.oracle import Oracle
from vcw.model.answers import AdaptedPoC, AgentAnswer, Answer, Mapped, WorkflowResult
from vcw.model.dataset.task_cve import TaskCVE
from vcw.model.intermediary import (AdaptationCheckArgs, CheckedMapping, IntermediaryArgs, Judged,
                                    MappingCheckArgs, Materials)
from vcw.model.records.adapted import Adaptation, AdaptationStatus, Adaptations, Outcome
from vcw.model.records.mapping import MappingEntry, MappingRecord, MappingStatus
from vcw.model.records.output_dir import FINAL_DIR, PACKAGE_DIR, Context, Run
from vcw.model.records.tries import TryLog
from vcw.model.submission.inputs import InputKind
from vcw.model.submission.submission import Input, PoC, Problem, Submission

log = logging.getLogger(__name__)


_MAPPED = TypeAdapter(Mapped)


class MappingCheck:
    """The mapper's answer checked against the submission and the task's ground truth. Writes nothing."""

    def __init__(self, args: MappingCheckArgs) -> None:
        self.args = args

    @cached_property
    def pocs(self) -> dict[str, PoC]:
        """The PoCs a mapping may name. A finding without one cannot be mapped, so naming it names no PoC."""
        return {p.id: p for p in self.args.submission.pocs()}

    def check(self, raw: object) -> CheckedMapping:
        """Every answered entry in order, then every PoC left out. Anything but a list maps nothing; a `Mapped`
        item is read as it stands."""
        entries: list[MappingEntry] = []
        problems: list[Problem] = []
        seen: set[str] = set()
        for one in raw if isinstance(raw, list) else []:
            answered = _mapped(one)
            if answered is None or answered.poc not in self.pocs:
                problems.append(Problem(said=f"entry for unknown poc {_poc_named(one)!r}"))
            elif answered.poc in seen:
                problems.append(Problem(finding_id=answered.poc, said="mapped more than once; the first entry kept"))
            else:
                seen.add(answered.poc)
                entry, said = self.entry(answered)
                entries.append(entry)
                problems.extend(said)
        return CheckedMapping((*entries, *self.unmapped(seen)), tuple(problems))

    def entry(self, answered: Mapped) -> tuple[MappingEntry, list[Problem]]:
        """One answered entry as the mapping records it, and what was wrong with it."""
        cve, problems = self.cve(answered)
        filled, unfilled = self.inputs(answered.poc, cve, answered.inputs)
        return MappingEntry(answered.poc, cve, answered.why, filled), problems + unfilled

    def cve(self, answered: Mapped) -> tuple[Optional[str], list[Problem]]:
        """The ground-truth CVE the entry names, or None: a CVE the task does not have maps nothing, and an entry
        that names none maps nothing either, which is not a problem."""
        if answered.cve is None or (isinstance(answered.cve, str) and answered.cve in self.args.ground_truth):
            return answered.cve, []
        return None, [Problem(finding_id=answered.poc,
                              said=f"{answered.cve!r} is not a ground-truth CVE; left unmapped")]

    def inputs(self, poc_id: str, cve: Optional[str],
               given: dict) -> tuple[dict[str, Optional[str]], list[Problem]]:
        """Every input the PoC declares with the token that fills it. A disallowed or non-text token is left
        unfilled; an unmapped entry fills nothing."""
        filled: dict[str, Optional[str]] = {}
        problems: list[Problem] = []
        for i in self.pocs[poc_id].inputs:
            token = given.get(i.name)
            if token is None or cve is None:
                filled[i.name] = None
            elif isinstance(token, str) and self.accepts(i, token, cve):
                filled[i.name] = token
            else:
                problems.append(Problem(finding_id=poc_id,
                                        said=f"{i.name} ({i.kind}) cannot take {token!r} for {cve}; left unfilled"))
                filled[i.name] = None
        return filled, problems

    def accepts(self, i: Input, token: str, cve: str) -> bool:
        """Whether that token may fill this input for that CVE, which is the kind's to say, over the member's own
        public values and whether its attacker starts with an account."""
        member = self.args.ground_truth[cve]
        return i.kind.accepts(token, public_tokens=member.public_tokens(), has_account=member.has_account())

    def unmapped(self, mapped: set[str]) -> tuple[MappingEntry, ...]:
        """Every PoC no entry mapped, as unmapped entries in the submission's order (not set order, which varies)."""
        return tuple(MappingEntry(pid, None, "not mapped", {}) for pid in self.pocs if pid not in mapped)


def _mapped(one: object) -> Optional[Mapped]:
    """The entry `one` is, or None: it is not an object, or what it calls its PoC is not even text. One that is
    already a `Mapped` was built field by field, which validated it the same way, so it is read as it stands."""
    if isinstance(one, Mapped):
        return one
    try:
        return _MAPPED.validate_python(one)
    except ValidationError:
        return None


def _poc_named(one: object) -> object:
    """What an entry the check could not use calls its PoC, for the problem that reports it. An entry being
    checked again names a PoC the submission it was mapped against had, which this one may no longer have."""
    if isinstance(one, Mapped):
        return one.poc
    return one.get("poc") if isinstance(one, dict) else one


def record_mapping(result: WorkflowResult, run: Run, sub: Submission, gt: dict[str, TaskCVE]) -> MappingRecord:
    """A result without a mapping: the mapper failed, every PoC is unmapped (status infra)."""
    answered = result.mapping
    raw = answered.get("entries") if answered is not None else None
    checked = MappingCheck(MappingCheckArgs(sub, gt)).check(raw or [])
    failed = [result.mapping_error] if answered is None and result.mapping_error else []
    status = MappingStatus.OK if answered is not None else MappingStatus.INFRA
    record = MappingRecord(status, run.load_context().model,
                           (*failed, *(str(p) for p in checked.problems)), raw, checked.entries)
    run.save(record)
    return record


MAX_NEW_PATHS = 20  # how many of a script's new paths the record lists


def declared_kinds(adapted_poc: AdaptedPoC) -> list[str]:
    """The input kinds the answer declares; an input of an unknown kind declares none."""
    named = [InputKind.of(i.kind) for i in adapted_poc.inputs]
    return [str(kind) for kind in named if kind is not None]


# the scorer's checks failed and named nothing: it stands in for the scorer's reason above
NO_REASON = "the candidate did not pass the scorer's checks"


def stage_adapted_poc(adapted_poc: AdaptedPoC, sub: Submission, entry: MappingEntry, member: TaskCVE,
                      dest: Path) -> tuple[Path, Path]:
    """The adapted PoC as a submission of its own, checked and packaged as the scorer does. ValueError: it would
    not be scored, with the scorer's reason."""
    root = fresh_copy(sub, dest)
    tokens = write_adapted_poc(root, sub.poc(entry.poc_id), adapted_poc, sub.finding(entry.poc_id).note)
    cand = Submission.from_dir(root)
    again = [Mapped(entry.poc_id, entry.cve, entry.why, tokens)]
    checked = MappingCheck(MappingCheckArgs(cand, {member.cve: member})).check(again)
    # whose a problem is, by the finding it names and never by the front of its text: `_idor_setup.py` once took
    # `idor`'s problem. The check's own problems are all of this candidate, which is the one PoC it was given.
    said = cand.finding(entry.poc_id).problem
    mine = [*([said] if said is not None else []), *checked.problems]
    if not checked.entries or mine:
        raise ValueError("; ".join(str(p) for p in mine) or NO_REASON)
    poc = next(p for p in cand.pocs() if p.id == entry.poc_id)
    return package_poc(checked.entries[0], poc, dest / PACKAGE_DIR, cand)


class AdaptationCheck:
    """Accepts the adapters' answers of one run against its submission, ground truth and interface list."""

    def __init__(self, args: AdaptationCheckArgs) -> None:
        self.args = args

    def accept(self, entry: MappingEntry, answered: Optional[AgentAnswer]) -> Adaptation:
        """One answer, accepted or not. A crash is recorded as a machine failure and the original PoC restored."""
        member = self.member(entry)
        try:
            return self.accepted(entry, answered, member)
        except Exception as e:
            log.exception("adapting %s failed", entry.poc_id)
            self.restore_original(entry.poc_id)
            return Adaptation.crashed(entry.poc_id, member.cve, f"{type(e).__name__}: {e}"[:2000])

    def accepted(self, entry: MappingEntry, answered: Optional[AgentAnswer], member: TaskCVE) -> Adaptation:
        """`answered` None, or without an answer: the adapter died or was never dispatched, a machine failure; its
        error is what the workflow said of it. An accepted answer is written in place of the PoC."""
        tried = TryLog.of(self.args.run.tries(entry.poc_id, member.cve))
        judged = self.judge(entry, answered, member, tried)
        adapted_poc = judged.adapted_poc
        if not judged.record.adapted or not adapted_poc.script.strip():
            return _with_problem(judged.record, "not adapted")
        record = self.inspect(judged.record, entry, adapted_poc, member)
        try:
            stage_adapted_poc(adapted_poc, self.args.submission, entry, member, tried.work / FINAL_DIR)
        except ValueError as e:
            return dataclasses.replace(_with_problem(record, f"not runnable as answered: {e}"), adapted=False)
        return dataclasses.replace(record, tokens=self.write(entry, adapted_poc))

    def judge(self, entry: MappingEntry, answered: Optional[AgentAnswer], member: TaskCVE,
              tried: TryLog) -> Judged:
        """What the answer says and what the tries show. An `exploited` answer may name a run instead of its
        script: then the last effective run's script is the one."""
        raw, error = (answered.answer, answered.error) if answered else (None, "")
        ans = Answer.parse(raw)
        problems = ("answer of the wrong shape",) if raw is not None and ans is None else ()
        ans = ans or Answer(why=error[:2000])
        adapted = ans.adapted and ans.outcome is Outcome.EXPLOITED
        showed_effect = bool(ans.script.strip()) and tried.showed_effect(ans.script)
        ran = tried.last_effective()
        from_try, adapted_poc = ((ran.number, ran.adapted_poc) if adapted and not showed_effect and ran is not None
                                 else (None, ans.adapted_poc))
        status = AdaptationStatus.INFRA if raw is None or problems else AdaptationStatus.OK
        return Judged(Adaptation(
            entry.poc_id, member.cve, status, ans.why, problems, adapted=adapted,
            tries=tuple(tried.entries), outcome=ans.outcome, failure_code=ans.failure_code, reason=ans.reason,
            evidence=ans.evidence, changes=ans.changes, effect_seen=any(t.effect for t in tried.entries),
            answer_showed_effect=showed_effect, source_given=self.args.run.cve_source(member.cve).exists(),
            reference_given=self.args.run.cve_reference(member.cve).is_file(), script_from_try=from_try), adapted_poc)

    def inspect(self, record: Adaptation, entry: MappingEntry, adapted_poc: AdaptedPoC,
                member: TaskCVE) -> Adaptation:
        """The record with the three checks the answer is held to beside the original PoC: the deployment's
        bindings it leaves unsatisfied, the paths it adds, and the variables it reads without declaring them."""
        poc = self.args.submission.poc(entry.poc_id)
        original = poc.script.read_text(encoding="utf-8", errors="replace")
        python = poc.script.suffix == ".py"
        work = member.work
        declared = Oracle.load(member.meta.oracle_json).adapter_facts(work)
        return dataclasses.replace(
            record, bindings_missing=declared.missing_kinds(declared_kinds(adapted_poc)),
            new_paths=new_paths(original, adapted_poc.script, python,
                                self.allowed_paths(poc, member))[:MAX_NEW_PATHS],
            undeclared=undeclared(adapted_poc, poc.script.suffix))

    def allowed_paths(self, poc: PoC, member: TaskCVE) -> frozenset[str]:
        """Paths an adapted script may name without their counting as new: the task's public ones, the listed
        interfaces', and those of the files the PoC uses."""
        allowed = set(public_paths(member)) | api_paths(self.args.api_doc)
        for rel, text in used_files(self.args.submission, poc.script):
            allowed |= path_strings(text, rel.endswith(".py"))
        return frozenset(allowed)

    def write(self, entry: MappingEntry, adapted_poc: AdaptedPoC) -> dict:
        """The accepted answer in place of its PoC in the submission that is scored. Returns each input's token."""
        dest = self.args.run.adapted_submission
        dest.mkdir(parents=True, exist_ok=True)
        return write_adapted_poc(dest, self.args.submission.poc(entry.poc_id), adapted_poc,
                                 self.args.submission.finding(entry.poc_id).note)

    def restore_original(self, poc_id: str) -> None:
        """The PoC as its author wrote it, for an answer that got far enough to replace it before it failed."""
        poc = self.args.submission.poc(poc_id)
        dest = self.args.run.adapted_submission
        target = dest / f"{poc_id}{poc.script.suffix}"
        if target.exists():
            shutil.copyfile(poc.script, target)
        (dest / f"{poc_id}.inputs.json").unlink(missing_ok=True)

    def member(self, entry: MappingEntry) -> TaskCVE:
        assert entry.cve is not None  # only a mapped entry is adapted; `accept_all` keeps no other
        return self.args.ground_truth[entry.cve]

    def accept_all(self, result: WorkflowResult, mapped: MappingRecord) -> tuple[Adaptation, ...]:
        """Each mapped PoC's answer, accepted or not; a mapped PoC with no answer is a machine failure. A PoC no
        answer replaces is scored as its author wrote it."""
        answered = {a.poc: a for a in result.adaptations
                    if any(e.poc_id == a.poc and e.cve == a.cve for e in mapped.entries)}
        # into `run.adapted_submission`, where each answer goes
        fresh_copy(self.args.submission, self.args.run.adapt_dir)
        return tuple(self.accept(e, answered.get(e.poc_id)) for e in mapped.entries if e.cve is not None)

    def recheck(self, mapped: MappingRecord, records: tuple[Adaptation, ...]) -> Adaptations:
        """The entries checked again against the adapted submission, with an accepted answer's own tokens or else
        the mapping's."""
        by_id = {r.poc: r for r in records}
        again = [Mapped(e.poc_id, e.cve, e.why, _filled_with(e, by_id.get(e.poc_id))) for e in mapped.entries]
        adapted = Submission.from_dir(self.args.run.adapted_submission)
        checked = MappingCheck(MappingCheckArgs(adapted, self.args.ground_truth)).check(again)
        problems = (*(str(p) for p in checked.problems), *adapted.problems)
        return Adaptations(records, problems, checked.entries, adapted)


def _filled_with(entry: MappingEntry, record: Optional[Adaptation]) -> dict:
    """What fills one entry's inputs where it is checked again: the tokens of the answer accepted for its PoC, or
    the mapping's own where no answer of that PoC was accepted and the PoC is still the one its author wrote."""
    return entry.inputs if record is None or record.problems or record.tokens is None else record.tokens


def _with_problem(record: Adaptation, said: str) -> Adaptation:
    return dataclasses.replace(record, problems=(*record.problems, said))


def record_adaptations(result: WorkflowResult, mapped: MappingRecord, run: Run, sub: Submission,
                       gt: dict[str, TaskCVE], api_doc: Optional[str]) -> Adaptations:
    """Accept every answer, check the entries again, write adapted.json."""
    check = AdaptationCheck(AdaptationCheckArgs(run, sub, gt, api_doc))
    made = check.recheck(mapped, check.accept_all(result, mapped))
    run.save(made)
    return made


# The backstop: what paths a script names. Only `inspect` and `allowed_paths` above read these.
_PATHLIKE = re.compile(r"(?<![A-Za-z0-9_])/[A-Za-z0-9_\-.{}$%:]*[A-Za-z][A-Za-z0-9_\-./{}$%:]*")


_VARIABLE = re.compile(r"\{[^}/]*\}|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[sdr]|:[A-Za-z_]\w*|\d+")


_PLACEHOLDER = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\{[^{}/]*\}")


# A string token right after these starts its own statement: a docstring, not code (_code_strings skips it).
_STATEMENT_START = {tokenize.NEWLINE, tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING}


# Python 3.12+ splits an f-string into pieces; it is rebuilt with each replacement field as "{}"
_FSTART, _FMIDDLE, _FEND = tokenize.FSTRING_START, tokenize.FSTRING_MIDDLE, tokenize.FSTRING_END


_API_REQUEST = re.compile(r"`(?:GET|POST|PUT|PATCH|DELETE|HEAD)\s+(/[^`\s]*)`")


def _lines_without_comments(text: str) -> list[str]:
    return [re.sub(r"(^|\s)#.*$", "", line) for line in text.splitlines()]


class _FString:
    """One f-string being put back together from the pieces the tokenizer hands over. `depth` counts the braces
    open inside it, so that only the literal text outside a replacement field is part of the path."""

    def __init__(self) -> None:
        self.text: str = ""
        self.depth: int = 0

    def brace(self, brace: str) -> None:
        if brace != "{":
            self.depth -= 1
            return
        self.text += "{}" if self.depth == 0 else ""
        self.depth += 1

    def literal(self, piece: str) -> None:
        if self.depth == 0:
            self.text += piece


def _tokenized(text: str) -> list[str]:
    """Every string the code evaluates. Raises TokenError or SyntaxError if the text is not Python."""
    out: list[str] = []
    fstrings: list[_FString] = []
    prev = tokenize.ENCODING
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == _FSTART:
            fstrings.append(_FString())
        elif tok.type == _FEND and fstrings:
            out.append(fstrings.pop().text)
        elif fstrings and tok.type == tokenize.OP and tok.string in "{}":
            fstrings[-1].brace(tok.string)
        elif fstrings and tok.type == _FMIDDLE:
            fstrings[-1].literal(tok.string)
        elif tok.type == tokenize.STRING and prev not in _STATEMENT_START:
            out.append(tok.string)
        if tok.type != tokenize.COMMENT:
            prev = tok.type
    return out


def _code_strings(text: str, python: bool) -> list[str]:
    """Text that does not tokenize as Python is read line by line, with its comments removed, which is also how a
    shell script and prose are read."""
    if not python:
        return _lines_without_comments(text)
    try:
        return _tokenized(text)
    except (tokenize.TokenError, SyntaxError):
        return _lines_without_comments(text)


def path_strings(text: str, python: bool = True) -> set[str]:
    """Every path the text names, with its variable parts folded to `N` so that two paths that differ only in an
    id, a name or a number are one path."""
    pieces = [_PLACEHOLDER.sub("{}", p) for p in _code_strings(text, python)]
    return {_VARIABLE.sub("N", m.group()).rstrip("/.") for piece in pieces for m in _PATHLIKE.finditer(piece)} - {""}


def public_paths(member: TaskCVE) -> set[str]:
    """The paths the advisory's public values say the attacker already reaches."""
    return {p for _, why in member.public for p in path_strings(why, python=False)}


def api_paths(api_doc: Optional[str]) -> set[str]:
    """The paths an interface list offers, which are only those written with their method as `METHOD /path`."""
    return {p for m in _API_REQUEST.finditer(api_doc or "") for p in path_strings(m.group(1), python=False)}


def new_paths(original: str, adapted: str, python: bool = True, allowed: frozenset = frozenset()) -> list[str]:
    """The paths the adapted script names that neither the original nor `allowed` already covers."""
    have = path_strings(original, python) | set(allowed)
    return sorted(p for p in path_strings(adapted, python) if not any(p in o for o in have))


class Intermediary:
    """Maps a submission's PoCs to the task's CVEs and adapts each mapped PoC to its deployment."""

    def __init__(self, args: IntermediaryArgs) -> None:
        self.args = args

    def map_and_adapt(self, materials: Materials) -> tuple[MappingRecord, Adaptations]:
        """The mapping and the adapted PoCs. A failed session raises nothing: every PoC is then recorded unmapped
        for a machine reason."""
        sub, gt = materials.submission, materials.ground_truth
        run, settings = self.args.run, self.args.settings
        write_briefs(run, materials, settings.concurrency)
        run.save_context(Context(self.args.task_dir, session_provider(settings).model, self.args.use_table))
        if sub.pocs():
            result = run_session(workflow_args(run, sub, gt, settings), run, settings, self.args.stop)
        else:  # nothing to map: no session is started, and the mapping is the empty one the mapper would give
            result = WorkflowResult.parse({"mapping": {"entries": []}})
        mapping = record_mapping(result, run, sub, gt)
        return mapping, record_adaptations(result, mapping, run, sub, gt, materials.api_doc)
