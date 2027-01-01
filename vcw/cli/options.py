import inspect
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from fire import helptext, trace

from vcw.model.dataset.release import Release
from vcw.model.settings import Settings
from vcw.utils.errors import InputError
from vcw.utils.settings import load

GLOBAL_VALUED = ("--data", "--release")  # the global options that take a value, which is never a command's name


@dataclass(frozen=True)
class Dataset:
    """The two global options: where the releases are kept and which one to use. The release is opened only when
    a command needs it."""
    data: Optional[Path] = None
    release: Optional[str] = None

    def open(self) -> Release:
        return Release.open(self.release, self.data)


def whole(option: str, value: object, least: int = 1) -> int:
    """Fire hands over whatever the word looked like, so a number is checked where it comes in."""
    if isinstance(value, bool) or not isinstance(value, int) or value < least:
        raise InputError(f"{option} must be a whole number, at least {least}")
    return value


def settings_for(config: Optional[str], concurrency: Optional[int]) -> Settings:
    """The settings a command was given: its --config file over the others, with --concurrency over that."""
    cfg = load(Path(str(config)) if config else None)
    if concurrency is None:
        return cfg
    return cfg.model_copy(update={"concurrency": whole("--concurrency", concurrency)})


def commands_of(cls: type) -> dict[str, Callable[..., object]]:
    """The methods that are commands, by the name the command line calls each of them."""
    return {name: fn for name, fn in vars(cls).items() if callable(fn) and not name.startswith("_")}


def command_named(cls: type, argv: list[str]) -> Optional[str]:
    """The first word that names a command and is not the value of --data or --release."""
    commands = commands_of(cls)
    return next((a for before, a in zip(["", *argv], argv) if a in commands and before not in GLOBAL_VALUED), None)


def unknown_option(cls: type, argv: list[str]) -> Optional[str]:
    """The first --option, before any `--`, that neither `vcw` nor the command named in argv takes. Fire would
    report it only after the command has run."""
    name = command_named(cls, argv)
    known = set(inspect.signature(cls.__init__).parameters) | {"help"}
    if name:
        known |= set(inspect.signature(commands_of(cls)[name]).parameters)
    for arg in argv[:argv.index("--")] if "--" in argv else argv:
        if arg.startswith("--") and arg[2:].split("=")[0].replace("-", "_") not in known:
            return arg.split("=")[0]
    return None


def help_text(cls: type, argv: list[str]) -> str:
    """The help of `vcw`, or of the command named in argv, as fire writes it."""
    shown = trace.FireTrace(cls, name="vcw")
    name = command_named(cls, argv)
    if name is None:
        return helptext.HelpText(cls, trace=shown)
    method = getattr(cls(), name)
    shown.AddAccessedProperty(method, name, [name], None, None)
    return helptext.HelpText(method, trace=shown)
