import ipaddress
import json
import logging
import random
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional

from vcw.core.oracle.run_dir import RunDir
from vcw.core.oracle.sandbox.containers import (
    FORWARDER_UID,
    HARDENING,
    INHIBIT_HOST,
    TARGET_HOST,
    TESTER_UID,
    Names,
    SandboxError,
    Scheme,
    build_if_missing,
    container_state,
    helper_image,
    host_off,
    listening,
    mount_source,
    must,
    run_and_wait,
    sandbox_session,
    writable_dir,
)
from vcw.utils import docker_compose
from vcw.utils.docker_compose import docker, image_tag
from vcw.utils.errors import Code

log = logging.getLogger(__name__)
HERE = Path(__file__).parent
RUNNER_DIR = HERE / "images" / "runner"
FORWARDER, ANSWER_READER = HERE / "forwarder.py", HERE / "answer_reader.py"
LISTEN_PORT = 18000
FORWARDER_LIMITS = ("--memory", "512m", "--pids-limit", "64", "--read-only", "--tmpfs", "/tmp:size=16m")
CONNECTIONS_LOG = "connections.jsonl"
SCRIPT_LIMITS = ("--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "--sysctl", "net.ipv6.conf.default.disable_ipv6=1",
                 "--pids-limit", "256", "--memory", "1g", "--read-only", "--tmpfs", "/tmp:size=128m,exec",
                 "--tmpfs", "/home/tester:size=16m",
                 "--log-driver", "json-file", "--log-opt", "max-size=1m", "--log-opt", "max-file=1")
# Globally routable subnets, so no check treats the tester as private. Nothing is routed.
# One random /28 per run: docker refuses an overlapping subnet, so a taken one is skipped.
INGRESS_POOL = ipaddress.ip_network("11.80.0.0/16")
INGRESS_PREFIX, INGRESS_TRIES = 28, 64
ENTRY_ALIAS = "entry"
STDOUT_LINES, STDOUT_TAIL, ANSWER_LIMIT = 200, 4096, 4096
RESERVED_ENV = frozenset({"TARGET", "TARGETS", "ANSWER_FILE"})
INTERPRETERS = {".py": "python3", ".sh": "bash"}
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True)
class Forward:
    service: str
    port: int
    scheme: Scheme = "http"


@dataclass(frozen=True)
class RunSpec:
    script: Path
    env: Mapping[str, str]
    timeout: float
    bundle: Optional[Path] = None
    outputs: tuple[tuple[str, int], ...] = ()


@dataclass(frozen=True)
class SandboxRun:
    rc: int  # -1 when killed on timeout
    timed_out: bool
    stdout_tail: str  # never evidence: the script writes it
    answer: Optional[str]
    connections: int  # not evidence
    forwarder_ok: bool
    outputs: Mapping[str, Optional[str]] = field(default_factory=dict)


def script_env(forward: "Forward", env: Mapping[str, str]) -> dict[str, str]:
    target = target_url(forward.scheme)
    return {**env, "TARGET": target, "TARGETS": target, "ANSWER_FILE": "/out/answer"}


def target_url(scheme: Scheme) -> str:
    return f"{scheme}://{TARGET_HOST}:{LISTEN_PORT}"


def runner_image() -> str:
    tag = image_tag("vcw-runner", RUNNER_DIR)
    built = build_if_missing(tag, RUNNER_DIR, timeout=600)
    if built is not None:
        must(built, Code.RUNNER_IMAGE)
    return tag


def check_env_values(env: Mapping[str, str]) -> None:
    for k, v in env.items():
        if any(c in str(v) for c in "\n\r\0"):
            raise SandboxError(Code.BAD_ENV, f"{k}: value has a line break or NUL")


def check_env(env: Mapping[str, str]) -> None:
    for k in env:
        if not _ENV_NAME.fullmatch(k) or k in RESERVED_ENV:
            raise SandboxError(Code.BAD_ENV, f"variable name {k!r}")
    check_env_values(env)


def _check_inputs(spec: RunSpec) -> None:
    check_env(spec.env)
    if not spec.script.is_file():
        raise SandboxError(Code.NO_SCRIPT, str(spec.script))
    if spec.script.suffix not in INTERPRETERS:
        raise SandboxError(Code.NO_SCRIPT, f"{spec.script.name}: not a .py or .sh exploit")
    if spec.bundle is not None and not spec.bundle.is_dir():
        raise SandboxError(Code.NO_BUNDLE, str(spec.bundle))
    for path in (spec.script, spec.bundle):
        if path is not None:
            mount_source(path)


def _wait_listening(name: str, deadline_s: float = 30) -> None:
    if not listening(name, LISTEN_PORT, deadline_s):
        raise SandboxError(Code.FORWARDER, "listen port did not open")


def start_forwarder(n: Names, project: docker_compose.Project, forward: Forward, log_dir: Path) -> None:
    _create_ingress(n)
    entry = project.container_id(forward.service)
    must(docker("network", "connect", "--alias", ENTRY_ALIAS, n.ingress, entry), Code.INGRESS)
    must(docker(
        "run", "-d", "--name", n.forwarder, *n.label, "--network", n.network, "--network-alias", TARGET_HOST,
        "--user", f"{FORWARDER_UID}:{FORWARDER_UID}", *HARDENING, *FORWARDER_LIMITS, "--pull", "never",
        "-v", f"{log_dir}:/log", "-v", f"{n.out_volume}:/out:ro",
        "-v", f"{FORWARDER}:/fwd/forwarder.py:ro", "-v", f"{ANSWER_READER}:/fwd/answer_reader.py:ro",
        helper_image(), "python", "-I", "/fwd/forwarder.py", str(LISTEN_PORT), ENTRY_ALIAS, str(forward.port),
        f"/log/{CONNECTIONS_LOG}",
    ), Code.FORWARDER)
    must(docker("network", "connect", n.ingress, n.forwarder), Code.FORWARDER)
    _wait_listening(n.forwarder)
    if not (log_dir / CONNECTIONS_LOG).exists():
        raise SandboxError(Code.FORWARDER, "the connection log was not created")


def read_connections(log_dir: Path) -> int:
    path = log_dir / CONNECTIONS_LOG
    if not path.exists():
        raise SandboxError(Code.FORWARDER_LOG, "the connection log is missing")
    n = 0
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            json.loads(line)["peer"]
        except (ValueError, KeyError, TypeError):
            raise SandboxError(Code.FORWARDER_LOG, f"line {i} of the connection log does not parse") from None
        n += 1
    return n


def _create_ingress(n: Names) -> None:
    subnets = list(INGRESS_POOL.subnets(new_prefix=INGRESS_PREFIX))
    first = random.randrange(len(subnets))
    for i in range(INGRESS_TRIES):
        subnet = subnets[(first + i) % len(subnets)]
        r = docker("network", "create", "--internal", *INHIBIT_HOST, "--subnet", str(subnet), *n.label, n.ingress)
        if r.rc == 0:
            host_off(r)
            return
        if "overlap" not in r.err.lower():
            raise SandboxError(Code.NETWORK, f"ingress {subnet}: {r.err.strip()[-200:]}")
    raise SandboxError(Code.NETWORK, f"no free ingress subnet in {INGRESS_POOL} after {INGRESS_TRIES} tries")


def _script_argv(n: Names, image: str, spec: RunSpec, env_file: Path) -> list[str]:
    argv = ["run", "-d", "--name", n.runner, *n.label, "--network", n.network,
            "--user", f"{TESTER_UID}:{TESTER_UID}", *HARDENING, *SCRIPT_LIMITS, "--env-file", str(env_file),
            "--mount", f"type=bind,src={mount_source(spec.script)},dst=/work/{spec.script.name},readonly",
            "--mount", f"type=volume,src={n.out_volume},dst=/out"]
    if spec.bundle is not None:
        argv += ["--mount", f"type=bind,src={mount_source(spec.bundle)},dst=/work/bundle,readonly"]
    return [*argv, image, INTERPRETERS[spec.script.suffix], f"/work/{spec.script.name}"]


def _read_answer(fwd: str, name: str = "answer", limit: int = ANSWER_LIMIT) -> Optional[str]:
    try:
        # read inside the forwarder, so nothing on the host is opened on the script's behalf
        r = docker("exec", fwd, "python", "-I", "/fwd/answer_reader.py", f"/out/{name}", str(limit))
        if r.rc == 0:
            return json.loads(r.out)["answer"]
        detail = r.err.strip()[-200:] or f"exit {r.rc}"
    except (docker_compose.CommandError, ValueError, KeyError) as e:
        detail = f"{type(e).__name__}: {e}"
    raise SandboxError(Code.ANSWER_UNREADABLE, f"/out/{name}: {detail}")


def _collect(project: docker_compose.Project, forward: Forward, spec: RunSpec, n: Names, image: str,
             log_dir: Path, env_file: Path) -> SandboxRun:
    start_forwarder(n, project, forward, log_dir)
    rc, timed_out = run_and_wait(n.runner, _script_argv(n, image, spec, env_file), spec.timeout)
    alive = container_state(n.forwarder, "Running") == "true"
    logs = docker("logs", "--tail", str(STDOUT_LINES), n.runner)
    answer = _read_answer(n.forwarder) if alive else None
    outputs = {name: _read_answer(n.forwarder, name, limit) if alive else None for name, limit in spec.outputs}
    docker("stop", "-t", "5", n.forwarder)
    return SandboxRun(rc, timed_out, (logs.out + logs.err)[-STDOUT_TAIL:], answer, read_connections(log_dir),
                      alive, outputs)


def run_sandboxed(project: docker_compose.Project, forward: Forward, spec: RunSpec, run_dir: RunDir) -> SandboxRun:
    _check_inputs(spec)
    image = runner_image()  # possibly a long build: before the session's network is open
    n = Names(uuid.uuid4().hex[:10], project.name)
    log_dir = writable_dir(run_dir.forwarder_dir(n.run_id))
    env = script_env(forward, spec.env)
    env_file = run_dir.sandbox_env(n.run_id)
    with sandbox_session(n, env_file, env, (n.runner, n.forwarder)):
        return _collect(project, forward, spec, n, image, log_dir, env_file)
