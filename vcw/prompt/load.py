import re
from functools import lru_cache
from pathlib import Path
from typing import Mapping, Optional

from vcw.prompt import PromptError

HERE = Path(__file__).parent

# a blank to fill. Every blank of a file is filled in one pass, so a value that itself holds braces (a JSON block,
# a URL with a `{placeholder}` of its own) is never read as one. A document names its blanks in kebab case and its
# own text may hold braces the model is meant to read, which is why `str.format` is not what fills one.
_SLOT = re.compile(r"\{([a-z0-9_-]+)\}")


@lru_cache(maxsize=None)
def _text(name: str) -> str:
    return (HERE / name).read_text(encoding="utf-8")


def _fill_slots(where: str, text: str, given: Mapping[str, Optional[str]]) -> str:
    """Every blank filled from `given`. A blank nothing fills, a value of None, and a value of `given` that no blank
    uses are all errors: a text is never sent with a hole in it, nor short of what its caller meant to say."""
    used: set[str] = set()

    def one(blank: re.Match) -> str:
        name = blank.group(1)
        value = given.get(name)
        if value is None:
            raise PromptError(f"{where}: nothing fills {blank.group(0)}")
        used.add(name)
        return value

    filled = _SLOT.sub(one, text)
    idle = sorted(set(given) - used)
    if idle:
        raise PromptError(f"{where}: {', '.join(idle)} fills no blank of it")
    return filled


def document(name: str, **values: str) -> str:
    """The document file with every `{name}` filled. The file is exactly the text sent; an optional section's
    placeholder starts the line of the heading after it."""
    return _fill_slots(name, _text(name), values)


def template(name: str) -> str:
    """The file as it stands, blanks and all: for a text another runtime fills in (the workflow script, which can
    neither import this package nor read a file)."""
    return _text(name)


def agent_definition(name: str) -> Path:
    """The file of an agent definition. Claude Code reads it itself, so the plugin is assembled from it."""
    return HERE / name
