import re
from typing import Iterable, Mapping

from vcw.core.oracle.canary.secret_forms import MIN_SECRET, secret_forms
from vcw.utils.errors import Code, SetupError

_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
MAX_VALUE = 256


class OutsError(SetupError, ValueError):
    pass


def parse_outs(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for lineno, line in enumerate(text.split("\n"), 1):
        if line == "":
            continue
        name, sep, value = line.partition("=")
        if not sep or not _NAME.fullmatch(name):
            raise OutsError(Code.OUTS_INVALID, f"line {lineno}: expected name=value with a lowercase name")
        if not value or len(value) > MAX_VALUE or "\r" in value:
            raise OutsError(Code.OUTS_INVALID, f"line {lineno}: value must be 1-{MAX_VALUE} chars on one line")
        if name in out:
            raise OutsError(Code.OUTS_INVALID, f"line {lineno}: {name} given twice")
        out[name] = value
    return out


# OUT values may be shown in reports and handed to the PoC
def check_secrets(values: Mapping[str, str], secrets: Iterable[str]) -> None:
    lowered, encoded = [], []
    for s in secrets:
        if not s:
            continue
        lowered.append(s.lower())
        if len(s) >= MIN_SECRET:
            encoded.extend(secret_forms(s))
    for name, value in values.items():
        for text in (name, value):
            if any(s in text.lower() for s in lowered) or any(f in text for f in encoded):
                raise OutsError(Code.OUTS_SECRET, f"{name} contains a generated secret")


def require(values: Mapping[str, str], names: set[str]) -> None:
    missing = sorted(names - set(values))
    if missing:
        raise OutsError(Code.OUTS_MISSING, ", ".join(missing))


def same_keys(vulnerable: Mapping[str, str], fixed: Mapping[str, str]) -> None:
    if set(vulnerable) != set(fixed):
        diff = sorted(set(vulnerable) ^ set(fixed))
        raise OutsError(Code.OUTS_KEYS_DIFFER, ", ".join(diff))
