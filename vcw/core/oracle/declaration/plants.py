from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, Optional, Union

from pydantic import Field

from vcw.core.oracle.canary.run_values import flag_value, mark_value, new_key, random_value
from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.declaration.declared import Declared
from vcw.core.oracle.declaration.facts import Binding, ComposeFacts, SharedPlace
from vcw.core.oracle.declaration.locations import AnyLocation
from vcw.core.oracle.planting.placing import place_record, place_secret
from vcw.core.oracle.planting.planter import Observation, Placed
from vcw.core.oracle.sandbox import signer
from vcw.core.oracle.sandbox.containers import COLLECTOR_HOST
from vcw.core.oracle.sandbox.signer import count_marks
from vcw.prompt import PromptError, fill
from vcw.prompt.adapter import sentences
from vcw.utils import docker_compose
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.deployment.deployment import Deployment


def _place(where: Optional[str]) -> str:
    """The plant's place, for a sentence that names it. Only a plant with a location is asked for one, and such a
    plant always has a place (its `facts_where`); `prompt.fill` refuses a sentence with a hole in it anyway."""
    if where is None:
        raise PromptError("a sentence about a plant's place, with no place")
    return where


class Plant(Declared, ABC):
    name: constraints.Name  # how triggers and evidence of the same oracle refer to it
    # its `fresh` line goes after every other plant's; the adapter's prompt has always had the mark last
    facts_fresh_last: ClassVar[bool] = False

    def plants_a_secret(self) -> bool:
        """A value the attacker has no right to read. The records' mark then gets a token of its own, so a record
        that holds the mark is not read as the secret (`Deployment.redactor`)."""
        return False

    def answer_needs_receiver(self) -> bool:
        """Its value is served by a receiver of its own, so `Answered` evidence can only believe "no answer" where
        that receiver was up until the end."""
        return False

    def browser_victim(self) -> Optional[str]:
        """The victim whose browser holds its value, where one does: only that browser can have let the value out,
        and it must have been holding it. None where no browser holds it."""
        return None

    def facts_told_apart(self, facts: ComposeFacts) -> Optional[SharedPlace]:
        """Its place where another plant of its kind may name the same one, so the two have to be told apart;
        None where a kind's place is always its own. Two records on one table are the case this exists for."""
        return None

    def generate(self) -> dict:
        """Before anything starts: the EnvValues fields this plant needs (planted, initial_value, sign_key)."""
        return {}

    def compose(self, env: "Deployment", project):
        """Before compose up: the project, with this plant's override if it has one."""
        return project

    @abstractmethod
    def set_up(self, env: "Deployment") -> Placed:
        """After init: put it there and read it back."""

    def before_script(self, env: "Deployment") -> None:
        """Just before the script: start what only the application may reach (`env.start_receiver`)."""

    @abstractmethod
    def describe(self, env: "Deployment") -> str:
        """For the run's record; never includes a planted value."""

    def facts_blocks(self, facts: ComposeFacts) -> dict:
        """Its blocks of the adapter's deployment block."""
        return {}

    def facts_where(self, facts: ComposeFacts) -> Optional[str]:
        return None

    def facts_fresh(self, where: Optional[str]) -> Optional[str]:
        """What is fresh about it at every run, if anything."""
        return None

    def facts_answered(self, where: Optional[str]) -> list[Binding]:
        return []

    def facts_received(self, where: Optional[str]) -> list[Binding]:
        return []


class Secret(Plant):
    """A fresh random value per run that the attacker has no right to read."""
    kind: Literal["secret"] = "secret"
    owner: constraints.Name
    at: AnyLocation
    received_as: ClassVar[str] = "confidentiality"  # the `client.evidence` word when a victim's browser sends it

    def plants_a_secret(self) -> bool:
        return True

    def facts_blocks(self, facts: ComposeFacts) -> dict:
        return {"asset": {"owner": self.owner, "location": self.at.facts_shown(facts)}}

    def facts_where(self, facts: ComposeFacts) -> str:
        return self.at.facts_where(facts)

    def facts_fresh(self, where: Optional[str]) -> Optional[str]:
        return self.at.facts_secret(_place(where))

    def facts_answered(self, where: Optional[str]) -> list[Binding]:
        return [self.at.facts_read(_place(where))]

    def facts_received(self, where: Optional[str]) -> list[Binding]:
        return [Binding(fill(sentences.BROWSER_READS, where=_place(where)), ("callback_url",))]

    def generate(self) -> dict:
        return {} if self.at.read_from_app() else {"planted": flag_value()}

    def describe(self, env: "Deployment") -> str:
        return self.at.text(env.ctx.values)

    def set_up(self, env: "Deployment") -> Placed:
        return place_secret(env, self)


class Record(Plant):
    """Something the attacker has no right to change. `initial`: the oracle writes a fresh value first, or keeps
    what the application has."""
    kind: Literal["record"] = "record"
    owner: constraints.Name
    at: AnyLocation
    initial: Optional[Literal["plant", "snapshot"]] = None  # None: nothing is there before the attack
    facts_fresh_last: ClassVar[bool] = True

    def facts_told_apart(self, facts: ComposeFacts) -> SharedPlace:
        """Two records can sit on one table, so each is named by the row it selects."""
        return SharedPlace(self.facts_where(facts), self.at.facts_row())

    def generate(self) -> dict:
        return {"initial_value": mark_value()} if self.initial == "plant" else {}

    def set_up(self, env: "Deployment") -> Placed:
        return place_record(env, self)

    def describe(self, env: "Deployment") -> str:
        return self.at.text(env.ctx.values)

    def facts_where(self, facts: ComposeFacts) -> str:
        return self.at.facts_where(facts)

    def facts_fresh(self, where: Optional[str]) -> Optional[str]:
        return fill(sentences.FRESH_MARK, where=_place(where)) if self.initial == "plant" else None


class Canary(Plant):
    """A service only the application's containers can reach. Its address carries a nonce; it can answer a secret."""
    kind: Literal["canary"] = "canary"
    network: Optional[constraints.NetworkName] = None
    answers_secret: bool = False

    def answer_needs_receiver(self) -> bool:
        return True

    def facts_blocks(self, facts: ComposeFacts) -> dict:
        tier = {"tier": "response" if self.answers_secret else "blind"}
        return {"internal": tier if self.network is None else {**tier, "network": self.network}}

    def facts_answered(self, where: Optional[str]) -> list[Binding]:
        return [Binding(fill(sentences.INTERNAL_URL_FETCHED, tail=sentences.FETCH_ANSWERS), ("internal_url",))]

    def facts_received(self, where: Optional[str]) -> list[Binding]:
        return [Binding(fill(sentences.INTERNAL_URL_FETCHED, tail=sentences.FETCH_SILENT), ("internal_url",))]

    def generate(self) -> dict:
        return {"planted": random_value()} if self.answers_secret else {}

    def set_up(self, env: "Deployment") -> Placed:
        return Placed(None, Observation("unknown"), env.values.planted if self.answers_secret else None)

    def before_script(self, env: "Deployment") -> None:
        env.start_receiver(env.entry.service, network=self.network, secret=env.placed[self.name].value)

    def describe(self, env: "Deployment") -> str:
        return f"internal canary ({'response' if self.answers_secret else 'blind'} tier)"


class Signer(Plant):
    """A program installed in a service that signs a nonce when executed, and can report to the receiver. The
    signature is HMAC(key, SIGN_NONCE) with a key only the installed signer holds: reading files cannot give it."""
    kind: Literal["signer"] = "signer"
    service: constraints.ServiceName

    def generate(self) -> dict:
        return {"sign_key": new_key()}

    def compose(self, env: "Deployment", project):
        bad = signer.conflicts(project.config(), self.service)
        if bad:
            raise signer.SignerError(Code.SIGNER_CONFLICT, "; ".join(bad))
        path = env.run_dir.signer_override()
        return project.with_override(docker_compose.write_override(path, signer.override(self.service)))

    def set_up(self, env: "Deployment") -> Placed:
        """After init, so init cannot have touched the signer. Only execution markers after this baseline are
        the script's."""
        key = env.values.sign_key
        if key is None:  # `generate` above gives every run that installs a signer its own key
            raise signer.SignerError(Code.SIGNER_INSTALL, "the run has no signer key")
        cid = env.project.container_id(self.service)
        signer.install(cid, key, env.project.name)
        baseline = signer.check_installed(cid, key, env.project.name)
        return Placed(None, Observation("unknown"), env.values.signature, baseline=baseline)

    def before_script(self, env: "Deployment") -> None:
        if env.oracle.evidence.proof_of(self.name) == "receiver":
            env.start_receiver(self.service, alias=COLLECTOR_HOST)

    def executions(self, env: "Deployment") -> int:
        cid = env.project.container_id(self.service)
        return count_marks(cid, env.project.name) - env.placed[self.name].baseline

    def describe(self, env: "Deployment") -> str:
        proof = env.oracle.evidence.proof_of(self.name)
        ret = "echo" if proof == "answer" else proof
        return f"code execution in {self.service} (signature returned by {ret}, trigger {env.oracle.trigger.timing})"


class BrowserCanary(Plant):
    """A cookie in the victim's browser that only script running in the application's origin can take: not HTML
    injection, not the attacker's page. New for every run, so the script cannot know it."""
    kind: Literal["browser_canary"] = "browser_canary"
    victim: constraints.Name
    received_as: ClassVar[str] = "script"

    def browser_victim(self) -> str:
        return self.victim

    def facts_received(self, where: Optional[str]) -> list[Binding]:
        return [Binding(sentences.PAGE_SCRIPT, ("callback_url",))]

    def generate(self) -> dict:
        return {"planted": flag_value()}

    def set_up(self, env: "Deployment") -> Placed:
        if not env.values.planted:
            raise ValueError("script evidence without a canary value")
        return Placed(None, Observation("unknown"), env.values.planted)

    def describe(self, env: "Deployment") -> str:
        return f"script in the application's pages in {self.victim}'s browser (wb_canary cookie)"


AnyPlant = Annotated[Union[Secret, Record, Canary, Signer, BrowserCanary], Field(discriminator="kind")]
