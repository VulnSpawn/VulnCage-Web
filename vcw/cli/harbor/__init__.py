import shutil
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined


class TaskTemplate:
    """task-template/: what a task directory is written from. A `<name>.j2` file is rendered, any other copied."""

    def __init__(self, root: Path = Path(__file__).with_name("task-template")) -> None:
        self.root = root
        self._jinja = Environment(loader=FileSystemLoader(root), undefined=StrictUndefined, autoescape=False,
                                  trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)

    def render(self, name: str, out: Path, context: dict[str, Any]) -> None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self._jinja.get_template(f"{name}.j2").render(context), encoding="utf-8")

    def copy(self, name: str, out: Path) -> None:
        shutil.copyfile(self.root / name, out)


TEMPLATE = TaskTemplate()
