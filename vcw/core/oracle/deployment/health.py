import time
from dataclasses import dataclass, field
from typing import Mapping, Optional

from vcw.core.oracle.deployment.entry import EntryInfo, answers
from vcw.utils import docker_compose
from vcw.utils.errors import Code

CHECK_TRIES = 3  # one slow answer right after the script's traffic is not a build that does not serve
CHECK_GAP_S = 2.0
SETTLE_S = 3.0  # a service must keep the same process this long to count as up (a crash loop restarts it)


@dataclass(frozen=True)
class Snapshot:
    services: Mapping[str, tuple[str, int]]  # running service -> (started_at, pid)
    done: Mapping[str, str] = field(default_factory=dict)  # one-shot service that exited 0 -> started_at


def services(project: docker_compose.Project) -> list[str]:
    return sorted(project.config().get("services", {}))


def snapshot(project: docker_compose.Project) -> Snapshot:
    out, done = {}, {}
    for svc in services(project):
        st = project.state(svc, stopped=True)
        if st.running:
            out[svc] = (st.started_at, st.pid)
        elif st.finished:
            done[svc] = st.started_at
        else:
            raise docker_compose.CommandError(
                Code.NOT_HEALTHY, f"{svc}: {st.status or 'exited'} with code {st.exit_code}, {st.restarts} restarts")
    return Snapshot(out, done)


# run now: the health status Docker records changes only after `retries` failures in a row
def entry_check(st: docker_compose.ContainerState, tries: int = CHECK_TRIES) -> str:
    last = docker_compose.healthcheck_now(st.container_id)
    for i in range(tries):
        if i:
            time.sleep(CHECK_GAP_S)
            last = docker_compose.healthcheck_now(st.container_id)
        if last.rc == 0:
            return ""
    said = (last.err or last.out).strip().splitlines()
    return f"its healthcheck fails now (exit {last.rc}: {said[-1][:200] if said else 'no output'})"


def _problem(svc: str, st: docker_compose.ContainerState, entry: str) -> str:
    if svc == entry and st.running and st.health is not None:
        failed = entry_check(st, tries=1)  # wait_up asks again every second
        return f"{svc}: {failed}" if failed else ""
    if svc != entry and st.running and st.health in ("healthy", None):
        return ""
    if st.finished and svc != entry:
        return ""
    return f"{svc}: {st.status or 'not running'}, health {st.health}, {st.restarts} restarts"


def wait_up(project: docker_compose.Project, entry: str, timeout: float) -> list[str]:
    deadline = time.monotonic() + timeout
    while True:
        first = {svc: project.state(svc, stopped=True) for svc in services(project)}
        problems = [p for svc, st in first.items() if (p := _problem(svc, st, entry))]
        if not problems:
            time.sleep(SETTLE_S)
            for svc, st in first.items():
                now = project.state(svc, stopped=True)
                if (now.started_at, now.pid) != (st.started_at, st.pid) or _problem(svc, now, entry):
                    problems.append(_problem(svc, now, entry) or f"{svc}: restarted ({now.restarts} restarts)")
            if not problems:
                return []
        if time.monotonic() > deadline:
            return problems
        time.sleep(1.0)


def unchanged_and_healthy(before: Snapshot, project: docker_compose.Project, entry: str) -> bool:
    try:
        for svc, (started_at, pid) in before.services.items():
            st = project.state(svc)
            if not st.running or st.started_at != started_at or st.pid != pid:
                return False
            if svc == entry:
                if st.health is None or entry_check(st):
                    return False
            elif st.health not in ("healthy", None):
                return False
        for svc, started_at in before.done.items():
            st = project.state(svc, stopped=True)
            if not st.finished or st.started_at != started_at:
                return False
    except docker_compose.CommandError:
        return False
    return True


class HealthWatch:
    """Whether the deployment is still as it was just before the script: every service up, unrestarted and healthy,
    and on the fixed build the entry answering if it did then. Made right before the script runs."""

    def __init__(self, project: docker_compose.Project, entry: EntryInfo, fixed: bool):
        self._project, self._entry, self._fixed = project, entry, fixed
        self._before = snapshot(project)
        self._answered = self._entry_answers() if fixed else None
        self._last: Optional[bool] = None

    @property
    def entry_silent(self) -> bool:
        """The fixed build's entry did not answer before the script either, so it was not compared."""
        return self._answered is False

    def healthy(self) -> bool:
        """How the deployment compares with that moment now. Asked once per judgement, never cached: a part judged
        later is judged against what holds then."""
        self._last = self._judge()
        return self._last

    def judged(self) -> bool:
        """The answer the run records: what the judgement was given, or one asked now if nothing asked."""
        return self.healthy() if self._last is None else self._last

    def _judge(self) -> bool:
        if not unchanged_and_healthy(self._before, self._project, self._entry.service):
            return False
        # An entry that was already silent before the script says nothing about the script: not compared, and
        # the run's record says so (`entry_probe`).
        if not self._fixed or self._answered is False:
            return True
        return self._entry_answers()

    def _entry_answers(self) -> bool:
        """The published port is looked up again: a plant that restarts the service moves an unpinned one."""
        try:
            port = self._project.published_port(self._entry.service, self._entry.port)
        except docker_compose.CommandError:
            return False
        return answers(self._entry.scheme, port)
