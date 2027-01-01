import json
import re
import shutil
from pathlib import Path

from vcw.core.oracle import public_var
from vcw.model.answers import AdaptedPoC
from vcw.model.records.mapping import MappingEntry
from vcw.model.records.output_dir import SUBMISSION_DIR
from vcw.model.submission.inputs import PUBLIC_PREFIX, READ_PATH, InputKind, Token
from vcw.model.submission.submission import PoC, Submission

# Runs inside the PoC's container, so it imports nothing of vcw: it reads plan.json and runs the PoC with its inputs.
CONTAINER_ENTRY = Path(__file__).with_name("container_entry.py")


def input_plan(entry: MappingEntry, poc: PoC) -> dict[str, dict[str, object]]:
    """What fills each of the PoC's inputs, as plan.json carries it to the container."""
    out: dict[str, dict[str, object]] = {}
    for i in poc.inputs:
        token = entry.inputs.get(i.name)
        if token is None:
            continue
        if token.startswith(PUBLIC_PREFIX):
            out[i.name] = {"env": public_var(token[len(PUBLIC_PREFIX):])}
        else:
            known = Token.of(token)
            out[i.name] = known.plan_step(READ_PATH) if known is not None else {"env": token}
    return out


def package_poc(entry: MappingEntry, poc: PoC, dest: Path, sub: Submission) -> tuple[Path, Path]:
    """The PoC and plan.json win any name clash with support files."""
    if dest.exists():
        shutil.rmtree(dest)
    bundle = dest / "bundle"
    bundle.mkdir(parents=True)
    name = "__poc" + poc.script.suffix
    # Support files are left out under these two names, whether the submission has a file or a directory there, so
    # that the package's own two files are what the container reads. A directory would otherwise stop the package.
    ours = {"plan.json", name}
    for rel in sub.support:
        src = sub.root / rel
        if src.is_symlink() or not src.is_file() or Path(rel).parts[0] in ours:
            continue
        (bundle / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, bundle / rel)
    shutil.copyfile(poc.script, bundle / name)
    meta = {"script": name, "plan": input_plan(entry, poc),
            "internal": any(i.kind is InputKind.INTERNAL_URL and entry.inputs.get(i.name) for i in poc.inputs)}
    (bundle / "plan.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    shutil.copyfile(CONTAINER_ENTRY, dest / "exploit.py")
    return dest / "exploit.py", bundle


_PY_ENV = re.compile(r"""os\.(?:environ(?:\.get)?\s*[\[(]|getenv\s*\()\s*['"]([A-Z][A-Z0-9_]*)['"]""")
_SH_ENV = re.compile(r"\$\{?([A-Z][A-Z0-9_]*)")
_SH_SET = re.compile(r"(?:^|[\s;&|(])(?:(?:local|export|declare|readonly)\s+)?([A-Z][A-Z0-9_]*)\+?="
                     r"|\bread\s+(?:-\w+\s+)*([A-Z][A-Z0-9_]*)|\bfor\s+([A-Z][A-Z0-9_]*)\s+in\b", re.M)
# ANSWER_FILE is listed so reading it is not reported as undeclared
ALWAYS = frozenset({"PATH", "HOME", "LANG", "PWD", "SHELL", "USER", "TERM", "TMPDIR", "ANSWER_FILE"})


def undeclared(adapted_poc: AdaptedPoC, suffix: str = ".py") -> list[str]:
    pattern = _PY_ENV if suffix == ".py" else _SH_ENV
    have = set().union(ALWAYS, *(i.names for i in adapted_poc.inputs))
    if suffix != ".py":  # a shell script's own variables (X=..., read X, for X in, local/export X=) are not inputs
        have |= {g for groups in _SH_SET.findall(adapted_poc.script) for g in groups if g}
    return sorted({v for v in pattern.findall(adapted_poc.script) if v not in have})


def write_adapted_poc(root: Path, poc: PoC, adapted_poc: AdaptedPoC, note: str) -> dict[str, object]:
    """Tries and the final submission both write through here, after `stage_adapted_poc`'s checks, so an adapted
    PoC is tried exactly as it is scored. Returns each input's token."""
    (root / f"{poc.id}{poc.script.suffix}").write_text(adapted_poc.script, encoding="utf-8")
    manifest = [i.manifest() for i in adapted_poc.inputs]
    (root / f"{poc.id}.inputs.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    (root / f"{poc.id}.md").write_text(note, encoding="utf-8")
    # Only an input the adapter named in text has a token here. The manifest above keeps every input as answered,
    # so a name that is not text is reported when `stage_adapted_poc` loads what was written as a submission, which
    # is that PoC's problem. Keying this by the name as answered would instead raise on an unhashable one.
    return {i.name: i.filled_with for i in adapted_poc.inputs if isinstance(i.name, str)}


def fresh_copy(sub: Submission, dest: Path) -> Path:
    """`dest`/submission holding the submission's support files: where an adapted PoC and the final answers are
    written."""
    root = dest / SUBMISSION_DIR
    if dest.exists():
        shutil.rmtree(dest)
    root.mkdir(parents=True)
    for rel in sub.support:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(sub.root / rel, root / rel)
    return root
