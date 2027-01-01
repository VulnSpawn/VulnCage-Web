from typing import Iterator

from pydantic import BaseModel, ConfigDict


def _declared_in(thing) -> Iterator["Declared"]:
    if isinstance(thing, Declared):
        yield from thing.components()
    elif isinstance(thing, (tuple, list)):
        for item in thing:
            yield from _declared_in(item)
    elif isinstance(thing, dict):
        for item in thing.values():
            yield from _declared_in(item)


class Declared(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", validate_by_name=True, validate_by_alias=True,
                              serialize_by_alias=True)

    def components(self) -> Iterator["Declared"]:
        """Itself and every declared object inside it."""
        yield self
        for name in type(self).model_fields:
            yield from _declared_in(getattr(self, name))

    def task_scripts(self) -> tuple[str, ...]:
        """The task's own script files this part runs, each a file of the task's files. `Oracle.scripts` collects
        them from every part, so a kind that runs one of the task's scripts names it here and nowhere else."""
        return ()
