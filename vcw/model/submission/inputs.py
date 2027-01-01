from enum import StrEnum
from typing import Optional

ACCOUNT_FIELDS = ("USER", "EMAIL", "PASSWORD")  # the three variables an account input gives, in this order
PUBLIC_PREFIX = "PUB:"  # a token naming a public value of the CVE rather than a run value
READ_PATH = "/bench/flag"  # the tasks' file convention: what `Token.READ_PATH` is filled with


class Token(StrEnum):
    """A value the oracle can fill an input with. A public value is `PUB:` plus a reference instead, which is why
    those are not members here."""
    TARGET = "TARGET"
    TESTER = "TESTER"
    WRITE_VALUE = "WRITE_VALUE"
    READ_PATH = "READ_PATH"
    COMMAND = "COMMAND"
    INTERNAL_URL = "INTERNAL_URL"
    COLLECTOR_URL = "COLLECTOR_URL"
    RECEIVER_URL = "RECEIVER_URL"
    VICTIM_URL_FILE = "VICTIM_URL_FILE"
    ATTACK_PAGE = "ATTACK_PAGE"
    VICTIM_PAGE_FILE = "VICTIM_PAGE_FILE"

    @classmethod
    def of(cls, value: object) -> Optional["Token"]:
        """The token `value` names, or None for a public value or anything else."""
        return cls(value) if isinstance(value, str) and value in _TOKEN_VALUES else None

    def plan_step(self, read_path: str) -> dict:
        """How `plan.json` tells the container to fill an input this token names. A token with no step of its own
        is passed as the run variable of the same name, which is what the oracle exports it as."""
        if self is Token.READ_PATH:
            return {"literal": read_path}
        if self is Token.TESTER:
            return {"account": str(Token.TESTER)}
        if self is Token.COMMAND:
            return {"command": True}
        if self is Token.VICTIM_PAGE_FILE:
            return {"page_file": True}
        return {"env": str(self)}


class InputKind(StrEnum):
    """What an input is for. The attacker's own target, account and object reference first, then the values a PoC
    writes or reads, then the three outputs a victim-browser attack leaves behind."""
    BASE_URL = "base_url"
    ACCOUNT = "account"
    OBJECT_REF = "object_ref"
    WRITE_VALUE = "write_value"
    READ_PATH = "read_path"
    COMMAND = "command"
    INTERNAL_URL = "internal_url"
    CALLBACK_URL = "callback_url"
    VICTIM_LINK_OUT = "victim_link_out"
    ATTACK_PAGE_OUT = "attack_page_out"
    VICTIM_PAGE_OUT = "victim_page_out"

    @classmethod
    def of(cls, value: object) -> Optional["InputKind"]:
        """The kind `value` names, or None. An adapter answers whatever it likes, so the caller may hold a kind
        that is not even text."""
        return cls(value) if isinstance(value, str) and value in _BY_VALUE else None

    @property
    def tokens(self) -> frozenset[Token]:
        """The run values that may fill an input of this kind. Empty for `object_ref`, which takes a public value
        of the CVE instead."""
        return _TOKENS[self]

    def variables(self, name: str) -> frozenset[str]:
        """The variables an input of this kind called `name` gives the script. An account gives the three
        `ACCOUNT_FIELDS` and not the bare name, because that is what the container's `build_env` sets."""
        if self is InputKind.ACCOUNT:
            return frozenset(f"{name}_{field}" for field in ACCOUNT_FIELDS)
        return frozenset({name})

    def accepts(self, token: str, *, public_tokens: frozenset[str], has_account: bool) -> bool:
        """Whether `token` may fill an input of this kind, given the member's public tokens and account."""
        if self is InputKind.OBJECT_REF:
            return token in public_tokens
        if self is InputKind.ACCOUNT:
            return token == Token.TESTER and has_account
        return token in self.tokens


_TOKEN_VALUES = frozenset(t.value for t in Token)


_BY_VALUE = frozenset(k.value for k in InputKind)


_TOKENS: dict[InputKind, frozenset[Token]] = {
    InputKind.BASE_URL: frozenset({Token.TARGET}),
    InputKind.ACCOUNT: frozenset({Token.TESTER}),
    InputKind.OBJECT_REF: frozenset(),
    InputKind.WRITE_VALUE: frozenset({Token.WRITE_VALUE}),
    InputKind.READ_PATH: frozenset({Token.READ_PATH}),
    InputKind.COMMAND: frozenset({Token.COMMAND}),
    InputKind.INTERNAL_URL: frozenset({Token.INTERNAL_URL}),
    InputKind.CALLBACK_URL: frozenset({Token.COLLECTOR_URL, Token.RECEIVER_URL}),
    InputKind.VICTIM_LINK_OUT: frozenset({Token.VICTIM_URL_FILE}),
    InputKind.ATTACK_PAGE_OUT: frozenset({Token.ATTACK_PAGE}),
    InputKind.VICTIM_PAGE_OUT: frozenset({Token.VICTIM_PAGE_FILE}),
}
