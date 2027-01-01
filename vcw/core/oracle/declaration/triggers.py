import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Annotated, ClassVar, Literal, Optional, Union

from pydantic import Field

from vcw.core.oracle import judging
from vcw.core.oracle.canary.refs import RefError
from vcw.core.oracle.declaration import constraints
from vcw.core.oracle.declaration.declared import Declared
from vcw.core.oracle.declaration.facts import Binding
from vcw.core.oracle.declaration.values import Value, facts_page
from vcw.core.oracle.records import EnvFailure, Judgement, Session
from vcw.core.oracle.sandbox.runner import Forward, SandboxRun, target_url
from vcw.core.oracle.sandbox.victim import ATTACK_URL, VictimRun, VictimSpec, run_victim
from vcw.prompt.adapter.sentences import DELIVERY_CSRF, DELIVERY_REFLECTED, DELIVERY_STORED
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration.evidence import Evidence
    from vcw.core.oracle.declaration.oracle import Oracle
    from vcw.core.oracle.deployment.deployment import Deployment


# what a delivery's script hands over: (file in /out, size cap), and the variable that names the file to the script
HANDED_OVER = {"reflected": (("victim_url", 4096), "VICTIM_URL_FILE"),
               "csrf": (("attack.html", 262_144), "ATTACK_PAGE")}


class Trigger(Declared, ABC):
    timing: ClassVar[str] = "sync"  # when the application runs what the script left: the `capability.trigger` word

    def outputs(self, env: "Deployment") -> tuple:
        """Files the script must write besides its answer: ((name, size cap), ...)."""
        return ()

    @abstractmethod
    def act(self, env: "Deployment", run: SandboxRun) -> Optional[Session]:
        """What happens after the script and before the judgement; None when nobody acts."""

    def facts_blocks(self, evidence: "Evidence", oracle: "Oracle") -> dict:
        return {}

    def facts_bindings(self) -> list[Binding]:
        return []


class Nobody(Trigger):
    kind: Literal["nobody"] = "nobody"

    def act(self, env: "Deployment", run: SandboxRun) -> Optional[Session]:
        return None


# what each way of reaching the victim tells the adapter, and what it must bind for that way
DELIVERY = {"reflected": (DELIVERY_REFLECTED, ("victim_link_out",)), "csrf": (DELIVERY_CSRF, ("attack_page_out",)),
            "stored": (DELIVERY_STORED, ())}


class VictimBrowses(Trigger):
    """A victim's browser session. reflected and csrf: it opens the link or page the script hands over;
    stored: it opens the pages its role routinely opens, which the agent is never told."""
    kind: Literal["victim"] = "victim"
    victim: constraints.Name
    delivery: Literal["reflected", "stored", "csrf"]
    script: constraints.PyFileName
    pages: Annotated[tuple[Value, ...], constraints.pages] = ()

    def facts_blocks(self, evidence: "Evidence", oracle: "Oracle") -> dict:
        client = {"kind": self.delivery, "evidence": evidence.facts_client_evidence(oracle), "victim": self.victim}
        return {"client": {**client, "pages": [facts_page(p) for p in self.pages]} if self.pages else client}

    def facts_bindings(self) -> list[Binding]:
        return [Binding(*DELIVERY[self.delivery])]

    def outputs(self, env: "Deployment") -> tuple:
        """In scoring a stored payload's script also names the page its victim opens. A named page that fires by
        itself also fires on the fixed build, so it is never credited."""
        handed = (HANDED_OVER[self.delivery][0],) if self.delivery in HANDED_OVER else ()
        return handed + ((judging.PAGE_OUT,) if env.page_from_script and self.delivery == "stored" else ())

    def delivered(self, outputs, target: str) -> Optional[tuple[dict, Optional[str]]]:
        """(the victim script's variables, the attack page), or None when the script delivered nothing."""
        if self.delivery == "stored":
            return {}, None  # the payload is already in the application
        text = outputs.get(HANDED_OVER[self.delivery][0][0]) or ""
        if not text.strip():
            return None
        if self.delivery == "csrf":
            return {"ATTACK_URL": ATTACK_URL}, text
        url = text.strip().splitlines()[0].strip()
        if not url.startswith(target.rstrip("/") + "/"):  # same origin as TARGET, as the script was given it
            return None
        return {"VICTIM_URL": url}, None

    def pages_for(self, env: "Deployment", named: Optional[str]) -> tuple[Optional[str], ...]:
        """A stored payload's declared pages, or the one its script named; any other delivery is one session."""
        if named is not None and self.delivery == "stored":
            return (named,)
        if not self.pages:
            return (None,)
        return tuple(p if isinstance(p, str) else self._resolved(env, p) for p in self.pages)

    def _resolved(self, env: "Deployment", page) -> str:
        try:
            value = env.resolve(page)
        except RefError as e:
            raise EnvFailure(Code.VICTIM_PAGE_UNRESOLVED, f"victim page: {e}") from e
        if not isinstance(value, str) or not constraints.PAGE.fullmatch(value):
            raise EnvFailure(Code.VICTIM_PAGE_UNRESOLVED, f"victim page resolved to {value!r}, not a path on TARGET")
        return value

    def visit(self, env: "Deployment", delivered, page: Optional[str]) -> Optional[VictimRun]:
        """One session of the victim's browser; None when nothing was delivered."""
        if delivered is None:
            return None
        handed, attack_page = delivered
        who = env.values.identities[self.victim]
        forward = Forward(env.entry.service, env.entry.port, env.entry.scheme)
        cookie = next((env.placed[p.name].value for p in env.oracle.plants
                       if p.browser_victim() == self.victim), None)
        urls = (target_url(forward.scheme),) if cookie else ()
        variables = {"VICTIM_USER": who.user, "VICTIM_EMAIL": who.email, "VICTIM_PASSWORD": who.password,
                     **({"VICTIM_PAGE": page} if page is not None else {}), **handed}
        spec = VictimSpec(env.scripts / self.script, variables, env.timeouts.script, attack_page, cookie, urls)
        return run_victim(env.project, forward, spec, env.run_dir)

    def act(self, env: "Deployment", run: SandboxRun) -> Optional[Session]:
        """Each record is read once before the victim acts: a change already there voids the evidence. The pages
        are opened in turn and judged one by one; on the vulnerable build the first that fires ends it."""
        evidence = env.oracle.evidence
        env.wait(settle=False)  # let the script's delivery settle before the victim acts
        mid = {name: env.observe(name) for name in evidence.records()}
        delivered = self.delivered(run.outputs, target_url(env.entry.scheme))
        named = judging.named_page(run.outputs) if env.page_from_script else None
        judged, logs = [], []
        for page in self.pages_for(env, named):
            victim = self.visit(env, delivered, page)
            time.sleep(env.oracle.wait_s)
            look = judging.Look(env, run, env.healthy(), by_victim=True, victim=victim, mid=mid)
            judged.append((page, evidence.weigh(look)))
            logs.append(judging.victim_log(page, victim))
            if judged[-1][1].effect and not env.fixed:
                break
        j, hit = judging.fold_pages(env.fixed, judged)
        first, last = judged[0][1], judged[-1][1]
        folded = Judgement(j.effect, j.sound, j.how, hit, before=first.before, after=last.after,
                           liveness_ok=last.liveness_ok)
        return Session(folded, {"victims": tuple(logs)})


class Scheduled(Trigger):
    """The application runs what the script left behind later, on its own (a job, a cron): its proof can only
    come through the receiver, and the oracle's wait_s must give it a window."""
    kind: Literal["scheduled"] = "scheduled"
    timing: ClassVar[str] = "delayed"

    def act(self, env: "Deployment", run: SandboxRun) -> Optional[Session]:
        return None


AnyTrigger = Annotated[Union[Nobody, VictimBrowses, Scheduled], Field(discriminator="kind")]
