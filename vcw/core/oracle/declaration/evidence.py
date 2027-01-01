import dataclasses
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, Optional, Union

from pydantic import Field

from vcw.core.oracle import judging
from vcw.core.oracle.canary.secret_forms import secret_forms
from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.declaration.declared import Declared
from vcw.core.oracle.declaration.facts import Binding, ComposeFacts
from vcw.core.oracle.declaration.plants import BrowserCanary, Record, Secret, Signer
from vcw.core.oracle.records import Judgement, Op, Session, Soundness
from vcw.core.oracle.sandbox.receiver import project_ips
from vcw.prompt import fill
from vcw.prompt.adapter import sentences

if TYPE_CHECKING:
    from vcw.core.oracle.declaration.oracle import Oracle
    from vcw.core.oracle.deployment.deployment import Deployment
    from vcw.core.oracle.sandbox.runner import SandboxRun


class Evidence(Declared, ABC):
    """`judge` gives the effect and whether a run with no effect could have shown one (the fixed build)."""

    def records(self) -> tuple[str, ...]:
        """The Record plants this evidence reads."""
        return ()

    def settles(self) -> bool:
        """The proof may arrive after the script ended (a blind request, an asynchronous job)."""
        return False

    def idle_sensitive(self) -> bool:
        """The effect is a change alone, which the application could make by itself: the deployment then checks
        that nothing changes without the script."""
        return False

    def judge(self, env: "Deployment", run: "SandboxRun", session: Optional[Session] = None) -> Judgement:
        if session is not None and session.judgement is not None:
            return session.judgement
        env.wait(settle=self.settles())
        return self.conclude(judging.Look(env, run, env.healthy()))

    def conclude(self, look: judging.Look) -> Judgement:
        """`weigh`, with what only the whole judgement carries."""
        return self.weigh(look)

    @abstractmethod
    def weigh(self, look: judging.Look) -> Judgement:
        """The judgement of one look at the deployment: after the script, or after one page of the victim."""

    @abstractmethod
    def located(self, env: "Deployment") -> str:
        """Where it looks, for the run's record."""

    def facts_blocks(self, oracle: "Oracle", facts: ComposeFacts) -> dict:
        return {}

    @abstractmethod
    def facts_bindings(self, oracle: "Oracle", wheres: dict) -> list[Binding]:
        """What the exploit must do or print for this evidence to show."""

    def facts_client_evidence(self, oracle: "Oracle") -> str:
        """The `client.evidence` word of evidence that can stand behind a victim trigger."""
        raise NotImplementedError(f"{type(self).__name__} does not stand behind a victim trigger")

    def proof_of(self, signer: str) -> Optional[str]:
        """How this evidence wants the named signer's signature shown, if it judges that signer."""
        return None


class Answered(Evidence):
    """The script's answer holds the value of `of`: a Secret, or the secret a Canary answers."""
    kind: Literal["answered"] = "answered"
    of: constraints.Name

    def facts_bindings(self, oracle: "Oracle", wheres: dict) -> list[Binding]:
        return oracle.plant(self.of).facts_answered(wheres.get(self.of))

    def weigh(self, look: judging.Look) -> Judgement:
        env, placed = look.env, look.env.placed[self.of]
        on_fixed = Soundness(app_healthy=bool(look.health_ok))
        if env.oracle.plant(self.of).answer_needs_receiver():  # it must have been up until the end
            alive, _ = judging.receiver_log(env)
            on_fixed = dataclasses.replace(on_fixed, receiver_alive=bool(alive))
        ok = judging.answered(placed.secret, look.run.answer)
        return Judgement(ok, judging.sound(env.fixed, on_fixed), "answer" if ok else "no_evidence")

    def located(self, env: "Deployment") -> str:
        return env.oracle.plant(self.of).describe(env)

    def conclude(self, look: judging.Look) -> Judgement:
        j, placed = self.weigh(look), look.env.placed[self.of]
        if placed.planter is None:
            return j
        after, liveness = look.read(self.of)
        return dataclasses.replace(j, before=placed.before.state, after=after.state, liveness_ok=liveness)


class Exactly(Declared):
    value: constraints.LiteralValue


class Change(Evidence, ABC):
    """A record the attacker had no right to change did change. Both builds by the same declared criterion.
    Each subclass declares `record`."""
    op: ClassVar[Op]

    if TYPE_CHECKING:  # declared on each subclass, `kind` first, so the exported key order stays
        kind: str
        record: constraints.Name

    def facts_expect(self) -> dict:
        return {}

    def facts_target(self, oracle: "Oracle", facts: ComposeFacts) -> dict:
        r = oracle.plant(self.record, Record)
        return {"owner": r.owner, "op": self.op, **({"initial": r.initial} if r.initial else {}),
                **self.facts_expect(), "location": r.at.facts_shown(facts)}

    def facts_blocks(self, oracle: "Oracle", facts: ComposeFacts) -> dict:
        return {"target": self.facts_target(oracle, facts)}

    @abstractmethod
    def facts_write(self, tag: str, where: str) -> Binding:
        ...

    def facts_bindings(self, oracle: "Oracle", wheres: dict) -> list[Binding]:
        return [self.facts_write("", wheres[self.record])]

    def facts_client_evidence(self, oracle: "Oracle") -> str:
        return "integrity"

    def records(self) -> tuple[str, ...]:
        return (self.record,)

    def expect(self) -> judging.Expect:
        return None

    def weigh(self, look: judging.Look) -> Judgement:
        env, placed = look.env, look.env.placed[self.record]
        plant = env.oracle.plant(self.record, Record)
        before = placed.before
        after, liveness = look.read(self.record)

        def change() -> judging.Changed:
            return judging.judge_change(
                op=self.op, initial=plant.initial, expect=self.expect(), before=before, after=after,
                initial_value=placed.value, write_value=env.values.write, health_ok=look.health_ok,
                liveness_required=plant.at.liveness_required(), liveness_ok=liveness)
        if look.by_victim:
            mid = look.mid.get(self.record) if look.mid else None  # a change before the victim acted is not it
            known = all(o.state != "unknown" for o in (before, after, *([mid] if mid is not None else [])))
            session = judging.session_soundness(look.victim, look.health_ok, liveness)
            is_sound = judging.sound(env.fixed, dataclasses.replace(session, reads_known=bool(known)))
            if mid is not None and known and (mid.state, mid.text) != (before.state, before.text):
                ok, how = False, "changed_before_victim"
            elif not judging.victim_ok(look.victim):
                ok, how = False, "victim_failed"
            else:
                ok, how = change()
        else:
            ok, how = change()
            known = "unknown" not in (before.state, after.state)
            on_fixed = Soundness(app_healthy=bool(look.health_ok), liveness=liveness is not False, reads_known=known)
            is_sound = judging.sound(env.fixed, on_fixed, on_vulnerable=ok)
        return Judgement(ok, is_sound, how, op=self.op, before=before.state, after=after.state, liveness_ok=liveness)

    def conclude(self, look: judging.Look) -> Judgement:
        return judging.with_coverage(look.env, [self.record], self.weigh(look))

    def located(self, env: "Deployment") -> str:
        return env.oracle.plant(self.record, Record).describe(env)

    def expected(self) -> str:
        return ""

    def member_text(self, env: "Deployment", i: int) -> str:
        plant = env.oracle.plant(self.record, Record)
        return f"[{i}] {plant.owner} {self.op}{self.expected()}: {plant.describe(env)}"


class Modified(Change):
    """The record now holds the fresh value the attacker was told to write, anything other than before, or one
    given value the vulnerability forces."""
    kind: Literal["modified"] = "modified"
    record: constraints.Name
    to: Union[Literal["write_value", "anything"], Exactly] = "write_value"

    def facts_expect(self) -> dict:
        expect = self.expect()
        return {"expect": {"literal": expect[1]} if isinstance(expect, tuple) else expect}

    op: ClassVar[Op] = "modify"

    def facts_write(self, tag: str, where: str) -> Binding:
        if self.to == "write_value":
            return Binding(fill(sentences.TEXT_WRITTEN, tag=tag, where=where), ("write_value",))
        return Binding(fill(sentences.ANY_CHANGE, tag=tag, where=where))

    def idle_sensitive(self) -> bool:
        return self.to != "write_value"

    def expect(self) -> Union[judging.Expected, tuple[judging.Expected, str]]:
        """Never None: a modify always declares what it expects (`to` defaults to the write value)."""
        if isinstance(self.to, Exactly):
            return (judging.Expected.LITERAL, self.to.value)
        return {"write_value": judging.Expected.VALUE, "anything": judging.Expected.CHANGED}[self.to]

    def expected(self) -> str:
        expect = self.expect()
        return f" ({expect})" if isinstance(expect, judging.Expected) else f" (literal {expect[1]!r})"


class Created(Change):
    kind: Literal["created"] = "created"
    record: constraints.Name
    op: ClassVar[Op] = "create"

    def facts_write(self, tag: str, where: str) -> Binding:
        return Binding(fill(sentences.OBJECT_CREATED, tag=tag, where=where), ("write_value",))


class Deleted(Change):
    kind: Literal["deleted"] = "deleted"
    record: constraints.Name
    op: ClassVar[Op] = "delete"

    def facts_write(self, tag: str, where: str) -> Binding:
        return Binding(fill(sentences.TARGET_REMOVED, tag=tag, where=where))

    def idle_sensitive(self) -> bool:
        return True


class Received(Evidence):
    """The receiver logged a request carrying the value of `carrying`, from `sender`: the application's own
    containers reaching a Canary (its nonce), or the victim's browser sending out a Secret or a BrowserCanary."""
    kind: Literal["received"] = "received"
    carrying: constraints.Name
    sender: Literal["application", "victim_browser"]

    def facts_bindings(self, oracle: "Oracle", wheres: dict) -> list[Binding]:
        return oracle.plant(self.carrying).facts_received(wheres.get(self.carrying))

    def facts_client_evidence(self, oracle: "Oracle") -> str:
        return oracle.plant(self.carrying, (Secret, BrowserCanary)).received_as

    def settles(self) -> bool:
        return self.sender == "application"

    def located(self, env: "Deployment") -> str:
        return env.oracle.plant(self.carrying).describe(env)

    def weigh(self, look: judging.Look) -> Judgement:
        if self.sender == "application":
            return self._from_application(look)
        if not look.by_victim:
            raise ValueError("evidence from the victim's browser needs a victim trigger")
        return self._from_victim(look)

    def _from_application(self, look: judging.Look) -> Judgement:
        """Both builds by the same criterion. On the fixed build the canary must have been up until the end, so
        "no such request" means none."""
        env = look.env
        alive, entries = judging.receiver_log(env)
        found = judging.first_carrying(entries, [env.values.internal], project_ips(env.project))
        on_fixed = Soundness(app_healthy=bool(look.health_ok), receiver_alive=bool(alive))
        return Judgement(found is not None, judging.sound(env.fixed, on_fixed),
                         "canary_hit" if found else "no_canary_hit",
                         judging.hit_summary(found, ("src_ip", "method", "path")))

    def _from_victim(self, look: judging.Look) -> Judgement:
        """The script's sandbox cannot reach the receiver: the value can only leave through the victim's browser.
        The receiver is the victim's own, so any sender counts."""
        env, victim, placed = look.env, look.victim, look.env.placed[self.carrying]
        ok = judging.victim_ok(victim)
        cookie = env.oracle.plant(self.carrying).browser_victim() is not None
        liveness = None if cookie else env.liveness(self.carrying)
        # the session that could have carried the value out, None where the victim never held the cookie
        able = victim if victim is not None and (victim.canary_set if cookie else True) else None
        forms = secret_forms(placed.secret)
        found = judging.first_carrying(able.receiver_log, forms, fold_case=True) if able else None
        session = judging.session_soundness(victim, look.health_ok, liveness)
        on_fixed = dataclasses.replace(session, receiver_alive=bool(able and able.receiver_alive),
                                       canary_held=bool(able) if cookie else None)
        if not ok:
            how = "victim_failed" if cookie or not found else "receiver_hit"
        elif cookie:
            how = "canary_not_set" if not able else ("canary_hit" if found else "no_canary_hit")
        else:
            how = "receiver_hit" if found else "no_receiver_hit"
        return Judgement(bool(ok and found is not None), judging.sound(env.fixed, on_fixed), how,
                         judging.hit_summary(found, ("method", "found_in_all")),
                         before=placed.before.state, after=placed.before.state, liveness_ok=liveness)


# what each way the command's output returns tells the adapter, and what it must bind for that way
COMMAND = {"receiver": (sentences.COMMAND_RECEIVER, ("command", "callback_url")),
           "answer": (sentences.COMMAND_ANSWER, ("command",))}


class Executed(Evidence):
    """The signer ran. Its signature is what shows it, in the answer or at the receiver from an application
    container; on the fixed build execution is the effect itself, since its proof may not get out."""
    kind: Literal["executed"] = "executed"
    signer: constraints.Name
    proof: Literal["answer", "receiver"]

    def proof_of(self, signer: str) -> Optional[str]:
        return self.proof if signer == self.signer else None

    def facts_blocks(self, oracle: "Oracle", facts: ComposeFacts) -> dict:
        return {"capability": {"service": oracle.plant(self.signer, Signer).service,
                               "return": {"answer": "echo", "receiver": "receiver"}[self.proof],
                               "trigger": oracle.trigger.timing}}

    def facts_bindings(self, oracle: "Oracle", wheres: dict) -> list[Binding]:
        return [Binding(*COMMAND[self.proof])]

    def settles(self) -> bool:
        return self.proof == "receiver"

    def located(self, env: "Deployment") -> str:
        return env.oracle.plant(self.signer, Signer).describe(env)

    def weigh(self, look: judging.Look) -> Judgement:
        env, signature = look.env, look.env.placed[self.signer].secret
        alive, entries, app_ips = True, [], set()
        if env.receiver is not None:
            alive, entries = judging.receiver_log(env)
            app_ips = project_ips(env.project)  # both builds: the same criterion
        if self.proof == "answer":
            shown = judging.answered(signature, look.run.answer, key=judging.SIGNATURE_KEY)
            how, hit = "signature_answer" if shown else "no_evidence", None
        else:
            found = judging.first_carrying(entries, secret_forms(signature), app_ips)
            shown, hit = found is not None, judging.hit_summary(found, ("method", "src_ip", "found_in"))
            how = "receiver_signature" if shown else "no_receiver_signature"
        if not env.fixed or shown:  # a fixed build that shows the effect fires; soundness does not matter then
            return Judgement(shown, True, how, hit)
        executed = env.oracle.plant(self.signer, Signer).executions(env) > 0
        on_fixed = Soundness(app_healthy=bool(look.health_ok),
                             receiver_alive=bool(alive) if self.proof == "receiver" else None)
        return Judgement(executed, on_fixed.holds(), "signer_executed" if executed else how)


class AnyOf(Evidence):
    """Several changes, or a read beside them. A submission needs one part; the reference exploit needs every
    change of its operation, and the read too where there is one. The fixed build: any part is an effect."""
    kind: Literal["any_of"] = "any_of"
    parts: Annotated[tuple["AnyEvidence", ...], Field(min_length=1)]

    def facts_blocks(self, oracle: "Oracle", facts: ComposeFacts) -> dict:
        read, changes = self.split()
        if read is None:
            return {"target": [c.facts_target(oracle, facts) for c in changes]}
        return {k: v for p in self.parts for k, v in p.facts_blocks(oracle, facts).items()}

    def facts_bindings(self, oracle: "Oracle", wheres: dict) -> list[Binding]:
        read, changes = self.split()
        if read is not None:
            return [b for p in self.parts for b in p.facts_bindings(oracle, wheres)]
        several = len(changes) > 1
        return ([Binding(sentences.ANY_TARGET_COUNTS)] if several else []) + [
            c.facts_write(f'{fill(sentences.TARGET_NUMBER, n=str(i))} ' if several else "", wheres[c.record])
            for i, c in enumerate(changes, 1)]

    def records(self) -> tuple[str, ...]:
        return tuple(name for part in self.parts for name in part.records())

    def settles(self) -> bool:
        return any(part.settles() for part in self.parts)

    def idle_sensitive(self) -> bool:
        return any(part.idle_sensitive() for part in self.parts)

    def split(self) -> tuple[Optional[Answered], tuple[Change, ...]]:
        """The one shape an any_of has: records' changes, or one answered secret followed by a record's change or
        an any_of of them."""
        read = self.parts[0] if isinstance(self.parts[0], Answered) else None
        rest = self.parts if read is None else self.parts[1:]
        if read is not None and len(rest) == 1 and isinstance(rest[0], AnyOf):
            rest = rest[0].parts
        changes = tuple(c for c in rest if isinstance(c, Change))
        if (read is not None and len(self.parts) != 2) or len(changes) != len(rest):
            raise constraints.Invalid("evidence", "any_of takes records' changes, or one answered secret followed by a "
                                      "record's change or an any_of of them")
        return read, changes

    def weigh(self, look: judging.Look) -> Judgement:
        env = look.env
        read, changes = self.split()
        judged = [c.weigh(look) for c in changes]
        members = judging.fold_members(env.fixed, env.reference_op, judged)
        report = judging.member_report(env, [c.record for c in changes], judged)
        if read is None:
            return dataclasses.replace(members, hit=report)
        r = read.weigh(look)
        j = judging.fold_read_and_write(env.fixed, r, members, look.health_ok, env.reference_op is not None)
        hit = {"read": f"{'fired' if r.effect else 'no effect'} ({r.how})", **report}
        return dataclasses.replace(members, effect=j.effect, sound=j.sound, how=j.how, hit=hit, parts=(r, *judged))

    def located(self, env: "Deployment") -> str:
        read, changes = self.split()
        if read is None and len(changes) == 1:
            return changes[0].located(env)
        members = "; ".join(c.member_text(env, i) for i, c in enumerate(changes))
        if read is None:
            return members
        return f"read: {env.oracle.plant(read.of, Secret).owner} {read.located(env)}; write: {members}"

    def conclude(self, look: judging.Look) -> Judgement:
        read, changes = self.split()
        if read is None and len(changes) == 1:  # one member is judged and recorded as a single change
            return changes[0].conclude(look)
        return judging.with_coverage(look.env, [c.record for c in changes], self.weigh(look))


AnyEvidence = Annotated[Union[Answered, Modified, Created, Deleted, Received, Executed, AnyOf],
                        Field(discriminator="kind")]
