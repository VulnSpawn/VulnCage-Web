import json
import logging
import os
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional

from vcw.core.oracle.run_dir import CANARY_LOG_NAME, RunDir
from vcw.core.oracle.sandbox.containers import CANARY_HOST, SANDBOX_LABEL, docker, helper_image, helper_ref, listening
from vcw.utils import docker_compose
from vcw.utils.errors import Code, SetupError

SERVER = Path(__file__).resolve().parent / "canary_server.py"
SERVER_ARGV = ["python", "/canary.py"]
PORT = 8080
CANARY_UID = "10004"
log = logging.getLogger(__name__)


class ReceiverError(SetupError, RuntimeError):
    pass


@dataclass(frozen=True)
class ReceiverService:
    name: str
    log: Path


@dataclass(frozen=True)
class Carried:
    """A request that carried one of the forms looked for, and where. `places` is in search order, not record order."""
    request: "ReceivedRequest"
    places: tuple[str, ...]


@dataclass(frozen=True)
class ReceivedLine(ABC):
    """One line of the receiver's log as the canary server writes it; every reader of that log parses it here."""
    id: str
    time: float
    src_ip: str

    @staticmethod
    def parse(line: str) -> "ReceivedLine":
        """Raises ValueError on anything that is not one of the two lines that program writes; the caller names
        the code its own log is reported under."""
        raw = json.loads(line)
        if not isinstance(raw, dict):
            raise ValueError("not an object")
        shared = (str(raw.get("id", "")), float(raw.get("time", 0.0)), str(raw.get("src_ip", "")))
        if raw.get("conn"):
            return OpenedConnection(*shared)
        headers = tuple((str(k), str(v)) for k, v in raw.get("headers", []))
        return ReceivedRequest(*shared, method=str(raw.get("method", "")), path=str(raw.get("path", "")),
                               headers=headers, body=str(raw.get("body", "")))

    @staticmethod
    def read(path: Path) -> tuple["ReceivedLine", ...]:
        """Raises FileNotFoundError where the log is not there: a missing log is never "nothing was received"."""
        out = []
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                out.append(ReceivedLine.parse(line))
            except ValueError:
                raise ValueError(f"line {n} is not JSON") from None
        return tuple(out)

    @abstractmethod
    def carrying(self, forms: Iterable[str], fold_case: bool) -> Optional[Carried]:
        """This line where it carries one of `forms`, None where it does not. `fold_case`: a value obtained
        without its case (a blind read through SQL LIKE) still counts."""


@dataclass(frozen=True)
class OpenedConnection(ReceivedLine):
    """A connection from off the loopback, logged before any request is read. That something reached the receiver
    is all it says, so it carries no value: a blind request is judged on the connection, not on its contents."""

    def carrying(self, forms: Iterable[str], fold_case: bool) -> Optional[Carried]:
        return None


@dataclass(frozen=True)
class ReceivedRequest(ReceivedLine):
    """One request, as the server logged it before answering. A request with a body is logged twice: once on its
    head, once with the body and no headers."""
    method: str
    path: str
    headers: tuple[tuple[str, str], ...]
    body: str

    def carrying(self, forms: Iterable[str], fold_case: bool) -> Optional[Carried]:
        wanted = [f.lower() for f in forms] if fold_case else list(forms)

        def has(text: str) -> bool:
            return any(f in (text.lower() if fold_case else text) for f in wanted)
        path, _, query = self.path.partition("?")
        places = [name for name, text in (("path", path), ("query", query)) if has(text)]
        if any(has(v) for _, v in self.headers):
            places.append("header")
        if has(self.body):
            places.append("body")
        return Carried(self, tuple(places)) if places else None


def server_env(secret: Optional[str]) -> dict[str, str]:
    return {"CANARY_SECRET": secret or "", "CANARY_LOG": f"/log/{CANARY_LOG_NAME}",
            "CANARY_PORT": str(PORT)}


def server_mounts(log_dir: Path) -> list[str]:
    return ["-v", f"{log_dir}:/log", "-v", f"{SERVER}:/canary.py:ro"]


def _networks(project: docker_compose.Project, service: str, network: Optional[str]) -> list[str]:
    cid = project.container_id(service)
    r = docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", cid)
    if r.rc != 0:
        raise ReceiverError(Code.INTERNAL_NETWORK, r.err.strip()[-200:])
    attached = sorted(json.loads(r.out))
    if network is None:
        return attached
    nets = project.config().get("networks") or {}
    if network not in nets:
        raise ReceiverError(Code.INTERNAL_NETWORK, f"no network {network!r} in the compose configuration")
    name = nets[network].get("name") or f"{project.name}_{network}"
    if name not in attached:
        raise ReceiverError(Code.INTERNAL_NETWORK, f"the target service is not on network {network!r}")
    return [name]


def start_receiver_service(project: docker_compose.Project, service: str, network: Optional[str], run_dir: RunDir,
                           secret: Optional[str], alias: str = CANARY_HOST) -> ReceiverService:
    nets = _networks(project, service, network)
    helper_image()
    name = f"wbc-{uuid.uuid4().hex[:10]}"
    try:
        return _start(project, nets, name, run_dir, secret, alias)
    except BaseException:
        docker("rm", "-f", name)  # a half-started receiver must not stay attached to the project networks
        raise


def _start(project: docker_compose.Project, nets: list[str], name: str, run_dir: RunDir, secret: Optional[str],
           alias: str) -> ReceiverService:
    log_dir = run_dir.canary_dir()
    log_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(log_dir, 0o777)  # written by the receiver's fixed uid, not by this user
    env = server_env(secret)
    r = docker("run", "-d", "--name", name, "--label", f"{SANDBOX_LABEL}={project.name}",
               "--network", nets[0], "--network-alias", alias, "--user", f"{CANARY_UID}:{CANARY_UID}",
               "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "256m",
               "--pids-limit", "64", *server_mounts(log_dir),
               "--pull", "never", *[a for k in env for a in ("-e", k)], helper_ref(), *SERVER_ARGV,
               env=env)
    if r.rc != 0:
        raise ReceiverError(Code.CANARY, r.err.strip()[-300:])
    for net in nets[1:]:
        c = docker("network", "connect", "--alias", alias, net, name)
        if c.rc != 0:
            raise ReceiverError(Code.CANARY, c.err.strip()[-300:])
    if not listening(name, PORT):
        raise ReceiverError(Code.CANARY, "did not start listening")
    return ReceiverService(name, run_dir.canary_log(log_dir))


def stop_receiver_service(receiver: Optional[ReceiverService], before_reading: bool = False) -> None:
    if receiver is None:
        return
    r = docker("rm", "-f", receiver.name)
    if r.rc != 0 and "No such container" not in r.err:
        if before_reading:
            raise ReceiverError(Code.CANARY, f"cannot stop the canary before reading its log: {r.err.strip()[-200:]}")
        log.error("could not remove canary %s: %s", receiver.name, r.err.strip()[-200:])


def receiver_service_alive(receiver: ReceiverService) -> bool:
    r = docker("inspect", "--format", "{{.State.Running}}", receiver.name)
    return r.rc == 0 and r.out.strip() == "true"


def read_log(receiver: ReceiverService) -> tuple[ReceivedLine, ...]:
    try:
        return ReceivedLine.read(receiver.log)
    except OSError:
        raise ReceiverError(Code.CANARY_LOG, "the canary log is missing") from None
    except ValueError as e:
        raise ReceiverError(Code.CANARY_LOG, str(e)) from None


def project_ips(project: docker_compose.Project) -> set[str]:
    r = project.compose("ps", "-q", timeout=60)
    if r.rc != 0 or not r.out.split():
        raise ReceiverError(Code.CANARY_SOURCES, "cannot list the project's containers")
    ips: set[str] = set()
    for cid in r.out.split():
        i = docker("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid)
        if i.rc != 0:
            raise ReceiverError(Code.CANARY_SOURCES, f"cannot inspect {cid}")
        ips.update(i.out.split())
    if not ips:
        raise ReceiverError(Code.CANARY_SOURCES, "the project's containers have no IP address")
    return ips
