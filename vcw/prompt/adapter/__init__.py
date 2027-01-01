import json
from typing import Optional

from vcw.prompt import fill
from vcw.prompt.load import document

# what a brief writes in a block that has nothing to list
NONE = "(none)"

# the heading above the application's interface list, written into the deployment document only where a task has one
INTERFACES = "## The application's interfaces for logging in and finding objects\n\n{list}"

# one file next to the PoC, as the PoC document shows it
POC_FILE = "### `{path}`\n\n```\n{text}\n```"

# one file of the task's reference exploit, as reference.md shows it
REFERENCE_FILE = "### {path}\n\n```\n{text}\n```"


def poc_text(original: str, suffix: str, note: str, used: list[tuple[str, str]]) -> str:
    files = "\n\n".join(fill(POC_FILE, path=rel, text=text) for rel, text in used)
    return document("adapter/poc.md", suffix=suffix, script=original, files=files or NONE, note=note or NONE)


def deployment_text(f: dict, api_doc: Optional[str] = None) -> str:
    f = dict(f)
    bindings = "\n".join(f"- {b}" for b in f.pop("bindings", [])) or NONE
    fresh = "\n".join(f"- {v}" for v in f.pop("random_values", [])) or NONE
    return document("adapter/deployment.md", facts=json.dumps(f, indent=1, ensure_ascii=False),
                    interfaces=fill(INTERFACES, list=api_doc) + "\n\n" if api_doc else "",
                    fresh=fresh, bindings=bindings)


def reference_file(path: str, text: str) -> str:
    """One file of the task's reference exploit, as reference.md shows it."""
    return fill(REFERENCE_FILE, path=path, text=text)
