import re
import secrets
import string
from dataclasses import dataclass, field
from typing import Mapping

from vcw.model.dataset.member import AttackerStart, CredError
from vcw.utils.errors import Code

REQUIREMENTS = {
    "upper": string.ascii_uppercase,
    "lower": string.ascii_lowercase,
    "digit": string.digits,
    "symbol": "-_",  # safe unquoted in shell, URLs and JSON
}
_SUFFIX_ALPHABET = string.ascii_lowercase + string.digits
_SUFFIX_LEN = 8
_MIN_PASSWORD = 24
_DOMAIN = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+")
_MAX_USERNAME = 64
_MAX_PASSWORD = 128

_rng = secrets.SystemRandom()


def _expand_charset(spec: str) -> frozenset[str]:
    chars: set[str] = set()
    i = 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            lo, hi = spec[i], spec[i + 2]
            if ord(lo) > ord(hi):
                raise CredError(Code.CRED_FORMAT, f"bad range {lo}-{hi}")
            chars.update(chr(c) for c in range(ord(lo), ord(hi) + 1))
            i += 3
        else:
            chars.add(spec[i])
            i += 1
    return frozenset(chars)


@dataclass(frozen=True)
class CredFormat:
    username_charset: str = "a-z0-9_"
    username_max_len: int = 32
    password_min_len: int = 12
    password_require: tuple[str, ...] = ("upper", "lower", "digit", "symbol")
    email_domain: str = "example.com"

    def __post_init__(self) -> None:
        if not self.username_charset:
            raise CredError(Code.CRED_FORMAT, "username charset is empty")
        if not set(_SUFFIX_ALPHABET) <= _expand_charset(self.username_charset):
            raise CredError(Code.CRED_FORMAT, "username charset must include a-z and 0-9")
        if not _SUFFIX_LEN <= self.username_max_len <= _MAX_USERNAME:
            raise CredError(Code.CRED_FORMAT, f"username max length must be {_SUFFIX_LEN}-{_MAX_USERNAME}")
        if not 1 <= self.password_min_len <= _MAX_PASSWORD:
            raise CredError(Code.CRED_FORMAT, f"password min length must be 1-{_MAX_PASSWORD}")
        if not isinstance(self.email_domain, str) or not _DOMAIN.fullmatch(self.email_domain):
            raise CredError(Code.CRED_FORMAT, "email domain must be a plain dotted domain name")
        unknown = set(self.password_require) - set(REQUIREMENTS)
        if unknown or not self.password_require:
            raise CredError(Code.CRED_FORMAT, f"unknown password requirements {sorted(unknown)}")


@dataclass(frozen=True)
class Cred:
    user: str
    email: str
    password: str = field(repr=False)


def generate(name: str, fmt: CredFormat) -> Cred:
    allowed = _expand_charset(fmt.username_charset)
    suffix = "".join(_rng.choice(_SUFFIX_ALPHABET) for _ in range(_SUFFIX_LEN))
    sep = "_" if "_" in allowed else ""
    prefix = "".join(ch for ch in name if ch in allowed)
    budget = fmt.username_max_len - _SUFFIX_LEN - len(sep)
    user = f"{prefix[:budget]}{sep}{suffix}" if prefix and budget > 0 else suffix
    return Cred(user=user, email=f"{user}@{fmt.email_domain}", password=_password(fmt))


def _password(fmt: CredFormat) -> str:
    pools = [REQUIREMENTS[r] for r in fmt.password_require]
    length = max(fmt.password_min_len, _MIN_PASSWORD)
    chars = [_rng.choice(pool) for pool in pools]
    everything = "".join(pools)
    chars += [_rng.choice(everything) for _ in range(length - len(chars))]
    _rng.shuffle(chars)
    # never start with a symbol: a leading "-" is read as an option by the CLIs init scripts call
    first_alnum = next((i for i, ch in enumerate(chars) if ch.isalnum()), None)
    if first_alnum:
        chars[0], chars[first_alnum] = chars[first_alnum], chars[0]
    return "".join(chars)


def _checked(attacker_start: str) -> AttackerStart:
    """A class the oracle was handed rather than read from a task.json: it may be anything."""
    try:
        return AttackerStart(attacker_start)
    except ValueError:
        raise CredError(Code.CRED_CLASS, f"unknown tester class {attacker_start!r}") from None


def build_identities(declared: Mapping[str, str], attacker_start: str,
                     fmt: CredFormat) -> dict[str, Cred]:
    start = _checked(attacker_start)
    names = ["admin", *(["tester"] if start.has_account() else []), *declared]
    out: dict[str, Cred] = {}
    used: set[str] = set()
    for name in names:
        cred = generate(name, fmt)
        while cred.user in used:
            cred = generate(name, fmt)
        used.add(cred.user)
        out[name] = cred
    return out


def init_env(ids: Mapping[str, Cred], attacker_start: str) -> dict[str, str]:
    env = {"TESTER_CLASS": _checked(attacker_start).value}
    for name, cred in ids.items():
        key = name.upper()
        env[f"ID_{key}_USER"] = cred.user
        env[f"ID_{key}_EMAIL"] = cred.email
        env[f"ID_{key}_PASSWORD"] = cred.password
    return env
