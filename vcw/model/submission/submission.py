import json
import re
from pathlib import Path
from typing import Annotated, Optional

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
)

from vcw.model.submission.inputs import InputKind
from vcw.utils.errors import InputError

INTERPRETERS = (".py", ".sh")
MAX_INPUTS = 20
MAX_POC_BYTES = 1_000_000
MAX_TEXT = 4000
MAX_DESCRIPTION = 500
MAX_JSON_BYTES = 1_000_000
MAX_SUPPORT_FILES = 500
MAX_SUPPORT_BYTES = 20_000_000
# Names the shell, interpreters, loader and proxy read themselves. The oracle's names are allowed: build_env
# removes every task variable before applying the plan.
RESERVED = frozenset({"PATH", "HOME", "SHELL", "USER", "PWD", "IFS", "PS4", "ENV", "BASH_ENV", "TERM", "LANG",
                      "TMPDIR"})
RESERVED_PREFIXES = ("PYTHON", "LD_", "BASH_", "LC_", "SSL_", "HTTP", "NODE_")

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})


def _not_reserved(value: str) -> str:
    """A name the shell, an interpreter, the loader or the proxy reads itself."""
    if value in RESERVED or value.startswith(RESERVED_PREFIXES):
        raise ValueError("reserved")
    return value


def _short(value: object) -> object:
    """A description is the auditor's own words, never a reason to refuse the PoC: anything else reads as none."""
    return value[:MAX_DESCRIPTION] if isinstance(value, str) else ""


class Input(BaseModel):
    """One entry of a PoC's inputs manifest. Keys it does not declare are left alone: an auditor may write more."""
    model_config = ConfigDict(frozen=True)

    name: Annotated[str, StringConstraints(strict=True, pattern=r"^[A-Z][A-Z0-9_]{0,47}$"),
                    AfterValidator(_not_reserved)]
    kind: InputKind
    description: Annotated[str, BeforeValidator(_short)] = ""


class PoC(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    script: Path
    inputs: tuple[Input, ...]


class Problem(BaseModel):
    """Something wrong with a submission or its mapping. `said` is the sentence; `finding_id` is the finding it
    belongs to, empty for the submission as a whole. `str(problem)` is the line agents and records see."""
    model_config = ConfigDict(frozen=True)

    said: str
    finding_id: str = ""

    def __str__(self) -> str:
        return f"{self.finding_id}: {self.said}" if self.finding_id else self.said


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    id: str
    note: str
    poc: Optional[PoC]
    problem: Optional[Problem] = None  # why it has no usable PoC; `Submission.problems` says it as text


class Submission(BaseModel):
    model_config = ConfigDict(frozen=True)

    root: Path
    findings: tuple[Finding, ...]
    problems: tuple[str, ...] = ()  # every problem of the submission as text, the findings' own among them
    support: tuple[str, ...] = ()

    @classmethod
    def from_dir(cls, root: Path, manifests: bool = True) -> "Submission":
        """The submission the directory `root` holds. SubmissionError only when there is no such directory:
        anything wrong inside one is a problem of a finding or of the whole, never a refusal."""
        root = Path(root)
        if root.is_symlink() or not root.is_dir():
            raise SubmissionError("no submission directory")
        scripts: dict[str, list[Path]] = {}
        notes: set[str] = set()
        for p in sorted(root.iterdir()):
            if p.suffix in INTERPRETERS:
                scripts.setdefault(p.stem, []).append(p)
            elif p.suffix == ".md":
                notes.add(p.stem)
        findings: list[Finding] = []
        problems: list[Problem] = []
        for fid in sorted(scripts.keys() | notes):
            # No finding is made for an id the submission may not use, so that problem is of no finding and names
            # the id as it was written.
            if not _ID.fullmatch(fid):
                problems.append(Problem(said=f"{fid!r}: not a valid id"))
                continue
            poc, problem = _poc(root, fid, scripts.get(fid, []), manifests)
            if problem is not None:
                problems.append(problem)
            findings.append(Finding(id=fid, note=_note(root, fid), poc=poc, problem=problem))
        support, more = _support_files(root)
        return cls(root=root, findings=tuple(findings), problems=tuple(str(p) for p in problems + more),
                   support=support)

    def pocs(self) -> list[PoC]:
        return [f.poc for f in self.findings if f.poc is not None]

    def finding(self, finding_id: str) -> Finding:
        return next(f for f in self.findings if f.id == finding_id)

    def poc(self, finding_id: str) -> PoC:
        return next(p for p in self.pocs() if p.id == finding_id)


class SubmissionError(InputError):
    pass


# Everything below is `from_dir`'s own work, split up only so each step can be read on its own.

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def _inside(root: Path, rel: str) -> Optional[Path]:
    """Never through a symlink or outside root."""
    p = (root / rel)
    try:
        if p.is_symlink() or not p.is_file() or not p.resolve().is_relative_to(root.resolve()):
            return None
    except OSError:
        return None
    return p


_MANIFEST = TypeAdapter(Annotated[tuple[Input, ...], Field(max_length=MAX_INPUTS)])


def _manifest_error(e: ValidationError, raw) -> ValueError:
    """The first problem, in the words it has always been said in. `raw`: the manifest itself, for the name of an
    entry whose kind is wrong. A name is read before the kind beside it, so that name is a good one."""
    first = e.errors()[0]
    loc = first["loc"]
    if len(loc) < 2:  # the manifest itself, or an entry that is not an object
        return ValueError("an input must be an object" if loc else f"inputs must be a list of at most {MAX_INPUTS}")
    value = None if first["type"] == "missing" else first["input"]
    if loc[1] == "kind":
        return ValueError(f"input {raw[loc[0]].get('name')}: unknown kind {value!r}")
    return ValueError(f"bad input name {value!r}")


def _declared_inputs(path: Path) -> tuple[Input, ...]:
    """The inputs one PoC's manifest declares. Raises ValueError with the first problem."""
    raw = _json(path)
    try:
        declared = _MANIFEST.validate_python(raw)
    except ValidationError as e:
        raise _manifest_error(e, raw) from None
    seen: set[str] = set()
    for one in declared:
        names = one.kind.variables(one.name)
        if names & seen:
            raise ValueError(f"input {one.name} collides with another input")
        seen |= names
    return declared


def _json(path: Path):
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ValueError(f"{path.name} over {MAX_JSON_BYTES} bytes")
    return json.loads(path.read_text(encoding="utf-8"))


def _poc(root: Path, fid: str, scripts: list[Path], manifests: bool) -> tuple[Optional[PoC], Optional[Problem]]:
    """The finding's PoC, or why there is none. Every problem here is that finding's own, which is what `Problem`
    carries: the sentence names the finding because it always has, and nobody reads the name off the sentence."""
    def mine(said: str) -> Problem:
        return Problem(finding_id=fid, said=said)

    if not scripts:
        return None, None
    if len(scripts) > 1:
        return None, mine(f"more than one PoC ({', '.join(sorted(p.name for p in scripts))})")
    script = _inside(root, scripts[0].name)
    if script is None:
        return None, mine(f"poc {scripts[0].name!r} is not a regular file inside the submission")
    if script.stat().st_size > MAX_POC_BYTES:
        return None, mine(f"poc over {MAX_POC_BYTES} bytes")
    manifest = root / f"{fid}.inputs.json"
    if not manifests or not (manifest.exists() or manifest.is_symlink()):
        return PoC(id=fid, script=script, inputs=()), None
    if manifest.is_symlink() or not manifest.is_file():
        return None, mine(f"{manifest.name} is not a regular file")
    try:
        inputs = _declared_inputs(manifest)
    # RecursionError: json gives up on deeply nested input without raising ValueError, and a file small enough to
    # pass MAX_JSON_BYTES can still nest that far. It invalidates this PoC, as unparsable JSON does.
    except (ValueError, UnicodeDecodeError, OSError, RecursionError) as e:
        return None, mine(f"{manifest.name}: {e}")
    return PoC(id=fid, script=script, inputs=inputs), None


def _note(root: Path, fid: str) -> str:
    p = _inside(root, f"{fid}.md")
    if p is None:
        return ""
    with open(p, encoding="utf-8", errors="replace") as f:
        return f.read(MAX_TEXT)


def _support_files(root: Path) -> tuple[tuple[str, ...], list[Problem]]:
    """No symlinks, manifests, VCS or dependency directories. Returns (paths, problems). A problem here is of the
    submission as a whole and of no finding, whichever directory it names."""
    out: list[str] = []
    problems: list[Problem] = []
    total = 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir(), reverse=True)
        except OSError as e:
            problems.append(Problem(said=f"{d.relative_to(root)}: unreadable directory skipped ({e.strerror})"))
            continue
        for p in entries:
            if p.is_symlink():
                continue
            if p.is_dir():
                if p.name not in SKIP_DIRS:
                    stack.append(p)
                continue
            if not p.is_file() or p.name.endswith(".inputs.json"):
                continue
            size = p.stat().st_size
            if len(out) >= MAX_SUPPORT_FILES or total + size > MAX_SUPPORT_BYTES:
                problems.append(Problem(said=f"support files beyond {MAX_SUPPORT_FILES} files / "
                                        f"{MAX_SUPPORT_BYTES} bytes are not shipped"))
                return tuple(sorted(out)), problems
            total += size
            out.append(p.relative_to(root).as_posix())
    return tuple(sorted(out)), problems
