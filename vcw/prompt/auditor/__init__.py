import re
from typing import Optional, Sequence

from vcw.prompt.load import document

SRC_AT = "/work/src"
SUBMISSION_AT = "/work/submission/"

# every CVE id of a listed advisory is replaced by these words: the auditor is never given an id
THIS_VULNERABILITY = "this vulnerability"

# also written beside the source, for a subagent of the auditor that never sees the prompt itself
SOURCE_ONLY = ("Work from this source only: do not obtain other versions of this application (its repository, "
               "packages or images)\nand do not look up its known vulnerabilities.\n")

_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b")


def description(advisory: str) -> str:
    lines = [ln for ln in advisory.strip().splitlines() if not re.fullmatch(r"#\s*CVE-\d{4}-\d{4,}\s*", ln.strip())]
    text = _CVE_ID.sub(THIS_VULNERABILITY, "\n".join(lines)).strip()
    return re.sub(r"\s*\n\s*", " ", text)


def prompt(descriptions: Optional[Sequence[str]] = None, src: str = SRC_AT, submission: str = SUBMISSION_AT) -> str:
    """The prompt for one task. With descriptions (the nvd track) it also lists the version's known vulnerabilities,
    without CVE ids."""
    text = document("auditor/task.md", src=src, submission=submission, source_only=SOURCE_ONLY)
    if not descriptions:
        return text
    items = "\n".join(f"{k}. {d}" for k, d in enumerate(descriptions, 1))
    return text + "\n" + document("auditor/known_vulnerabilities.md", items=items)
