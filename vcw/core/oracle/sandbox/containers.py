import logging
import os
import re
import shutil
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Literal, Mapping, Optional, Sequence

from vcw.utils import docker_compose, proc
from vcw.utils.docker_compose import docker
from vcw.utils.errors import Code, CodedError, SetupError
from vcw.utils.files import write_env_file
from vcw.utils.settings import get_settings

log = logging.getLogger(__name__)
TESTER_UID, FORWARDER_UID = "10002", "10003"
SANDBOX_LABEL = "vcw.project"
OUT_TMPFS = f"size=1m,uid={TESTER_UID},gid={TESTER_UID},mode=0755"
CLEANUP_TIMEOUT_S = 300  # removing a container whose process ignores SIGTERM waits for the kill
HARDENING = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges")
INHIBIT_HOST = ("-o", "com.docker.network.bridge.inhibit_ipv4=true")
_MOUNT_SAFE = re.compile(r"/[A-Za-z0-9_./@+=-]*")  # no ',' or ':' (mount syntax), no whitespace


class SandboxError(SetupError, RuntimeError):
    pass


@dataclass(frozen=True)
class Names:
    run_id: str
    project: str

    network = property(lambda self: f"wbn-{self.run_id}")
    ingress = property(lambda self: f"wbi-{self.run_id}")  # the network between the forwarder and the entry
    forwarder = property(lambda self: f"wbr-{self.run_id}")
    runner = property(lambda self: f"wbs-{self.run_id}")
    out_volume = property(lambda self: f"wbv-{self.run_id}")
    # a victim session's three: the receiver it sends to, the site it is sent to, and the browser itself
    receiver = property(lambda self: f"wbq-{self.run_id}")
    attacker = property(lambda self: f"wba-{self.run_id}")
    browser = property(lambda self: f"wbb-{self.run_id}")
    label = property(lambda self: ("--label", f"{SANDBOX_LABEL}={self.project}"))


def must(r: docker_compose.Result, code: Code, error: Optional[type[CodedError]] = None) -> docker_compose.Result:
    if r.rc != 0:
        raise (error or SandboxError)(code, r.err.strip()[-300:] or f"exit {r.rc}")
    return r


def build_if_missing(tag: str, directory: Path, timeout: float) -> Optional[docker_compose.Result]:
    if docker("image", "inspect", tag).rc == 0:
        return None
    return docker("build", "-q", "-t", tag, str(directory), timeout=timeout)


def listening(container: str, port: int, deadline_s: float = 30) -> bool:
    probe = f"import socket; socket.create_connection(('127.0.0.1', {port}), 2).close()"
    deadline = time.monotonic() + deadline_s
    while docker("exec", container, "python", "-c", probe).rc != 0:
        if time.monotonic() > deadline:
            return False
        time.sleep(0.3)
    return True


def create_out_volume(n: "Names") -> None:
    must(docker("volume", "create", "--driver", "local", "--opt", "type=tmpfs", "--opt", "device=tmpfs",
                "--opt", f"o={OUT_TMPFS}", *n.label, n.out_volume), Code.VOLUME)


def mount_source(path: Path) -> str:
    # dockerd follows a symlink in a bind-mount source
    plain = os.path.normpath(os.path.abspath(path))
    if os.path.realpath(plain) != plain:
        raise SandboxError(Code.BAD_INPUT, f"{path} is or passes through a symlink")
    if not _MOUNT_SAFE.fullmatch(plain):
        raise SandboxError(Code.BAD_INPUT, f"{path}: unsupported characters in path")
    return plain


def writable_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o777)  # written by the forwarder's fixed uid, not by this user
    return path


def helper_ref() -> str:
    return get_settings().helper_image or PYTHON_IMAGE


def helper_image() -> str:
    """`helper_ref`, pulled if absent."""
    image = helper_ref()
    if docker("image", "inspect", image).rc != 0:
        must(docker("pull", "-q", image, timeout=600), Code.HELPER_IMAGE)
    return image


def create_network(n: Names) -> None:
    # --internal alone leaves the host's bridge address reachable; older engines ignore inhibit_ipv4, so check it
    host_off(must(docker("network", "create", "--internal", *INHIBIT_HOST, *n.label, n.network), Code.NETWORK))


def host_off(r: docker_compose.Result) -> None:
    bridge = f"br-{r.out.strip()[:12]}"
    addr = proc.run(["ip", "-4", "-o", "addr", "show", "dev", bridge], timeout=30)
    if addr.rc != 0 or addr.out.strip():
        raise SandboxError(Code.ISOLATION,
                           f"the host has an address on {bridge}: {addr.out.strip() or addr.err.strip()}")


def run_and_wait(name: str, argv: list[str], timeout: float) -> tuple[int, bool]:
    start = time.monotonic()
    must(docker(*argv), Code.RUN_FAILED)
    try:
        w = docker("wait", name, timeout=max(1.0, timeout - (time.monotonic() - start)))
    except docker_compose.CommandError as e:
        if e.code != Code.TIMEOUT:
            raise
        k = docker("kill", name)
        if k.rc != 0:  # the run already counts as timed out; the container goes with the run's cleanup
            log.warning("could not kill %s after its timeout: %s", name, k.err.strip()[-200:])
        return -1, True
    return int(must(w, Code.WAIT).out.strip()), False


def container_state(name: str, field: str) -> str:
    r = docker("inspect", "--format", f"{{{{.State.{field}}}}}", name)
    return r.out.strip() if r.rc == 0 else ""


def _exists(kind: str, name: str) -> bool:
    flag = ["ps", "-aq"] if kind == "container" else [kind, "ls", "-q"]
    r = docker(*flag, "--filter", f"name=^{name}$")
    return r.rc != 0 or bool(r.out.strip())  # when unsure, assume it is still there


def remove_ingress(n: Names) -> Optional[str]:
    r = docker("network", "inspect", "--format", "{{range $id, $c := .Containers}}{{$id}} {{end}}", n.ingress)
    if r.rc != 0:
        gone = "not found" in r.err.lower() or "no such network" in r.err.lower()
        return None if gone else f"network inspect {n.ingress}: {r.err.strip()[-120:]}"
    for cid in r.out.split():
        docker("network", "disconnect", "-f", n.ingress, cid)
    rm = docker("network", "rm", n.ingress)
    return None if rm.rc == 0 else f"network rm {n.ingress}: {rm.err.strip()[-120:]}"


def remove_run(n: Names, containers: Sequence[str], env_file: Path) -> list[str]:
    # docker's exit code is not enough: look again, since a leftover may hold a victim's password
    steps = [("container", c, ["rm", "-f", c]) for c in containers]
    steps += [("network", n.network, ["network", "rm", n.network]),
              ("volume", n.out_volume, ["volume", "rm", n.out_volume])]
    failures = []
    for kind, name, argv in steps:
        try:
            if _exists(kind, name):
                r = docker(*argv, timeout=CLEANUP_TIMEOUT_S)
                if _exists(kind, name):
                    failures.append(f"{kind} {name} is still there: {r.err.strip()[-120:]}".rstrip(": "))
        except docker_compose.CommandError as e:
            failures.append(f"{kind} {name}: {e.detail}")
    try:
        if (failure := remove_ingress(n)) is not None:
            failures.append(failure)
    except docker_compose.CommandError as e:
        failures.append(f"network {n.ingress}: {e.detail}")
    env_file.unlink(missing_ok=True)
    return failures


@contextmanager
def sandbox_session(n: Names, env_file: Path, env: Mapping[str, str], containers: Sequence[str],
                    private: Sequence[Path] = ()) -> Iterator[None]:
    """Creates a sandboxed run's env file, internal network and out volume; on exit removes them, `containers` and
    `private`. A cleanup failure is raised only if the body did not raise. Fetch images before entering."""
    try:
        start_session(n, env_file, env)  # inside the try: a network that would not be made leaves the env file
        yield
    except BaseException:
        end_session(n, containers, env_file, private, strict=False)
        raise
    end_session(n, containers, env_file, private, strict=True)


def start_session(n: Names, env_file: Path, env: Mapping[str, str]) -> None:
    """What `sandbox_session` makes on the way in, for a sandbox that is opened now and closed later instead."""
    write_env_file(env_file, env)
    create_network(n)
    create_out_volume(n)


def end_session(n: Names, containers: Sequence[str], env_file: Path, private: Sequence[Path] = (), *,
                strict: bool) -> None:
    """What it takes away on the way out. `strict`: a leftover fails the run."""
    failures = remove_run(n, containers, env_file)
    for path in private:
        try:
            if path.exists():
                shutil.rmtree(path)
        except OSError as e:
            failures.append(f"{path.name}: {e}")
    if failures:
        log.error("sandbox session cleanup: %s", "; ".join(failures))
        if strict:
            raise SandboxError(Code.CLEANUP_FAILED, "; ".join(failures))


# Dotted .test names in three registrable domains (target, attacker, internal): dotless names
# made a cross-site request look same-site on a fixed build (CVE-2026-40926).
# The last three are all the same receiver (receiver.py); the name says where it is attached and who reaches it.
TARGET_HOST = "app.target.test"  # the forwarder in front of the application's entry
ATTACKER_HOST = "attacker.evil.test"  # the attacker's site, which the victim's browser is sent to
RECEIVER_HOST = "receiver.evil.test"  # RECEIVER_URL: where a victim's browser sends something out
CANARY_HOST = "canary.internal.test"  # INTERNAL_URL: a URL only the application can reach
COLLECTOR_HOST = "collector.internal.test"  # COLLECTOR_URL: where the application's own code sends something out
# What the entry speaks, and with it the forwarder in front of it and the probe that asks whether it answers.
Scheme = Literal["http", "https"]


# Pinned by digest. An offline copy loads it under a plain tag, named by the settings' helper_image.
PYTHON_IMAGE = "python:3.12-slim@sha256:a6e34c598f2467ed0e9a8d349809fcd8b5c603269512df273a0bb1784edc11b1"
