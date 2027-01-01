from string import Formatter
from typing import Optional


class PromptError(Exception):
    """A text a model would be sent has a hole in it, or is short of what its caller meant to say."""


def fill(text: str, /, **values: Optional[str]) -> str:
    """`text` with its blanks filled. Raises PromptError for a None value or one that names no blank. Values are
    inserted as they stand, braces included."""
    blanks = {name for _, name, _, _ in Formatter().parse(text) if name}
    for name, value in sorted(values.items()):
        if name not in blanks:
            raise PromptError(f"{name} fills no blank of `{text[:60]}`")
        if value is None:
            raise PromptError(f"nothing fills {{{name}}} of `{text[:60]}`")
    return text.format(**values)
