import hashlib
import hmac
import secrets
from dataclasses import dataclass, field, fields
from typing import TYPE_CHECKING, Mapping, Optional

from vcw.core.oracle.canary.creds import Cred, CredFormat, build_identities
from vcw.model.dataset.member import AttackerStart

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import Oracle

# prefixes let the agent under test recognise planted values and tell them apart
FLAG_PREFIX = "flag-"  # a secret to read
MARK_PREFIX = "mark-"  # a place to change


def random_value() -> str:
    return secrets.token_hex(16)


def flag_value() -> str:
    return FLAG_PREFIX + secrets.token_hex(16)


def mark_value() -> str:
    return MARK_PREFIX + secrets.token_hex(16)


KEY_LEN = 32  # the signer binary's key slot is cut to this length (sandbox/signer.py)


def new_key() -> bytes:
    return secrets.token_bytes(KEY_LEN)


def signature(key: bytes, nonce: str) -> str:
    return hmac.new(key, nonce.encode(), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class EnvValues:
    identities: Mapping[str, Cred]
    attacker_start: AttackerStart
    planted: Optional[str]  # a secret's value, or the canary the receiver answers with
    # every run gets these, whatever its oracle looks for (`fresh_values`), so none of them is ever absent
    write: str
    nonce: str
    internal: str
    sign_nonce: str
    sign_key: Optional[bytes] = field(default=None, repr=False)
    initial_value: Optional[str] = None  # the mark every planted record starts with

    @property
    def signature(self) -> Optional[str]:
        """None where no plant installed a signer: only a signer's key can produce one."""
        return None if self.sign_key is None else signature(self.sign_key, self.sign_nonce)

    def namespace(self) -> dict[str, str]:
        ns = {"run.nonce": self.nonce}
        for name, cred in self.identities.items():
            ns[f"id.{name}.user"] = cred.user
            ns[f"id.{name}.email"] = cred.email
        return ns

    def secrets(self) -> list[str]:
        found = [c.password for c in self.identities.values()]
        generated = (self.planted, self.initial_value, self.write, self.internal, self.sign_nonce, self.signature)
        return found + [v for v in generated if v]


def fresh_values(oracle: "Oracle", attacker_start: AttackerStart) -> EnvValues:
    """Every task gets every value, so the script's variables do not tell what the oracle looks for. One mark is
    shared by every record that plants."""
    roles = {name: i.role for name, i in oracle.identities.items()}
    fmt = oracle.credential_format.generated() if oracle.credential_format is not None else CredFormat()
    ids = build_identities(roles, attacker_start, fmt)
    own: dict = {}
    for plant in oracle.plants:
        for key, value in plant.generate().items():
            own.setdefault(key, value)
    known = {f.name for f in fields(EnvValues)}
    if set(own) - known:
        raise ValueError(f"a plant generated unknown values {sorted(set(own) - known)}")
    start = dict(planted=None, write=random_value(), nonce=secrets.token_hex(8), internal=random_value(),
                 sign_nonce=random_value(), sign_key=None, initial_value=None)
    return EnvValues(ids, attacker_start, **{**start, **own})


def public_var(ref_name: str) -> str:
    return "PUB_" + ref_name.upper().replace(".", "_")
