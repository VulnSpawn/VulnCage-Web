from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Mapping, Optional, TypeVar, Union, overload

from vcw.core.oracle.canary.run_values import EnvValues
from vcw.core.oracle.canary.secret_forms import MIN_SECRET, secret_forms
from vcw.core.oracle.planting.planter import Placed
from vcw.core.oracle.records import Judgement

_T = TypeVar("_T")
NO_PLACED: Mapping[str, Placed] = MappingProxyType({})  # a default shared by every caller, so it cannot be written


@dataclass(frozen=True)
class Redactor:
    pairs: tuple[tuple[str, str], ...] = ()  # text -> token, longest text first

    @staticmethod
    def of(values: Optional[EnvValues], placed: Mapping[str, Placed] = NO_PLACED,
           secret_named: bool = False) -> "Redactor":
        """`secret_named`: a secret is planted, so the records' mark has its own token. `values` is None before a
        deployment has generated any, where there is nothing to redact yet."""
        if values is None:
            return Redactor()
        named = [(values.planted, "<PLANTED>"), (values.initial_value, "<R>" if secret_named else "<PLANTED>"),
                 (values.write, "<WRITE_VALUE>"), (values.nonce, "<run.nonce>"),
                 (values.internal, "<INTERNAL_NONCE>"), (values.sign_nonce, "<SIGN_NONCE>"),
                 (values.signature, "<SIGNATURE>"), *((p.value, "<PLANTED>") for p in placed.values())]
        for name, cred in values.identities.items():
            named += [(cred.password, f"<id.{name}.password>"), (cred.email, f"<id.{name}.email>"),
                      (cred.user, f"<id.{name}.user>")]
        seen: dict[str, str] = {}
        for text, token in named:
            if text:
                for form in (secret_forms(text) if len(text) >= MIN_SECRET else {text}):
                    seen.setdefault(form, token)
        return Redactor(tuple(sorted(seen.items(), key=lambda p: len(p[0]), reverse=True)))

    def text(self, value: str) -> str:
        for found, token in self.pairs:
            value = value.replace(found, token)
        return value

    @overload
    def anything(self, thing: str) -> str:
        ...

    @overload
    def anything(self, thing: _T) -> _T:
        ...

    def anything(self, thing):
        """Strings, and the strings inside mappings (keys too) and sequences; anything else as it is. A mapping
        comes back as a dict of the same shape, a sequence as its own type."""
        if isinstance(thing, str):
            return self.text(thing)
        if isinstance(thing, Mapping):
            return {self.anything(k): self.anything(v) for k, v in thing.items()}
        if isinstance(thing, (tuple, list)):
            return type(thing)(self.anything(v) for v in thing)
        return thing

    def judgement(self, judged: Judgement) -> Judgement:
        """`hit` is whatever the evidence kept of the request or change that counts, so its values are stringified
        here before they are redacted."""
        hit: Optional[Union[Mapping[str, object], dict]] = None
        if judged.hit is not None:
            hit = self.anything({str(k): str(v) for k, v in judged.hit.items()})
        return replace(judged, how=self.text(judged.how), hit=hit,
                       parts=tuple(self.judgement(p) for p in judged.parts))
