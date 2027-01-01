import logging
import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Optional

from vcw.core.oracle.run_dir import RunDir
from vcw.core.oracle.sandbox import receiver
from vcw.core.oracle.sandbox.containers import (
    ATTACKER_HOST,
    HARDENING,
    RECEIVER_HOST,
    Names,
    SandboxError,
    build_if_missing,
    container_state,
    docker,
    helper_image,
    listening,
    mount_source,
    must,
    run_and_wait,
    sandbox_session,
    writable_dir,
)
from vcw.core.oracle.sandbox.runner import Forward, check_env_values, read_connections, start_forwarder, target_url
from vcw.utils import docker_compose
from vcw.utils.docker_compose import image_tag
from vcw.utils.errors import Code

HERE = Path(__file__).parent
BROWSER_DIR = HERE / "images" / "browser"
BOOT_SCRIPT = HERE / "victim_boot.py"
HELD_FILE = "held"  # victim_boot.HELD_FILE: its verdict, "yes" only when every context held the canary when used
HELPER_UID = "10005"
RECEIVER_PORT, ATTACKER_PORT = receiver.PORT, 8000
# Chromium's own sandbox cannot start where the host restricts user namespaces: the container is the sandbox
BROWSER_LIMITS = ("--sysctl", "net.ipv6.conf.all.disable_ipv6=1", "--sysctl", "net.ipv6.conf.default.disable_ipv6=1",
                  "--pids-limit", "512", "--memory", "2g", "--shm-size", "256m", "--read-only",
                  "--tmpfs", "/tmp:size=512m,exec", "--tmpfs", "/home/pwuser:size=256m",
                  "--log-driver", "json-file", "--log-opt", "max-size=1m", "--log-opt", "max-file=1")
VICTIM_LOG_LINES, VICTIM_TAIL = 100, 4096
log = logging.getLogger(__name__)


def receiver_url(nonce: str) -> str:
    return f"http://{RECEIVER_HOST}:{RECEIVER_PORT}/{nonce}"


ATTACK_URL = f"http://{ATTACKER_HOST}:{ATTACKER_PORT}/attack.html"


@dataclass(frozen=True)
class VictimSpec:
    script: Path
    env: Mapping[str, str]
    timeout: float
    attack_page: Optional[str] = None
    canary: Optional[str] = None
    canary_urls: tuple[str, ...] = ()


@dataclass(frozen=True)
class VictimRun:
    rc: int  # -1 when killed on timeout
    timed_out: bool
    stdout_tail: str  # victim.py's output (trusted script, untrusted page content may show up)
    receiver_log: tuple[receiver.ReceivedLine, ...]
    receiver_alive: bool  # the receiver ran until the end: "nothing received" is meaningful
    visited: bool = False  # CSRF: the attacker's site served the page, otherwise any connection to the target
    forwarder_ok: bool = False
    connections: int = 0
    canary_set: bool = False


def browser_image() -> str:
    tag = image_tag("vcw-browser", BROWSER_DIR)
    built = build_if_missing(tag, BROWSER_DIR, timeout=1800)
    if built is not None:
        must(built, Code.BROWSER_IMAGE)
    return tag


def _helper(name: str, n: Names, alias: str, mounts: list[str], env: Mapping[str, str], argv: list[str]) -> None:
    r = docker("run", "-d", "--name", name, *n.label, "--network", n.network, "--network-alias", alias,
               "--user", f"{HELPER_UID}:{HELPER_UID}", *HARDENING, "--read-only", "--memory", "256m",
               "--pids-limit", "64", "--pull", "never", *mounts, *[a for k in env for a in ("-e", k)],
               helper_image(), *argv, env=dict(env))
    must(r, Code.HELPER)


def _wait_port(name: str, port: int) -> None:
    if not listening(name, port):
        raise SandboxError(Code.HELPER, f"{name} did not start listening")


def _visited(connections: int, attacker: Optional[str]) -> bool:
    if attacker is not None:
        logs = docker("logs", attacker)
        # 127.0.0.1 is the oracle's own warm-up fetch
        return any('"GET /attack.html HTTP/1.1" 200' in line and not line.startswith("127.0.0.1 ")
                   for line in (logs.out + logs.err).splitlines())
    return connections > 0


def _session(project: docker_compose.Project, forward: Forward, spec: VictimSpec, run_dir: RunDir, n: Names,
             env_file: Path, image: str) -> VictimRun:
    fwd_log = writable_dir(run_dir.forwarder_dir(n.run_id))
    start_forwarder(n, project, forward, fwd_log)
    log_dir = writable_dir(run_dir.victim_receiver(n.run_id))
    _helper(n.receiver, n, RECEIVER_HOST, receiver.server_mounts(log_dir), receiver.server_env(None),
            receiver.SERVER_ARGV)
    _wait_port(n.receiver, RECEIVER_PORT)
    if spec.attack_page is not None:
        site = run_dir.attacker_site(n.run_id)
        site.mkdir()
        (site / "attack.html").write_text(spec.attack_page, encoding="utf-8")
        os.chmod(site, 0o755)
        os.chmod(site / "attack.html", 0o644)  # readable by the helper's uid whatever the umask
        _helper(n.attacker, n, ATTACKER_HOST, ["-v", f"{site}:/site:ro"], {},
                ["python", "-m", "http.server", str(ATTACKER_PORT), "--directory", "/site"])
        _wait_port(n.attacker, ATTACKER_PORT)
        fetch = (f"import urllib.request; urllib.request.urlopen('http://127.0.0.1:{ATTACKER_PORT}/attack.html', "
                 f"timeout=5).read()")
        must(docker("exec", n.attacker, "python", "-c", fetch), Code.ATTACKER)
    boot, mark_dir = [], None
    if spec.canary is not None:
        mark_dir = writable_dir(run_dir.canary_mark(n.run_id))
        boot = ["--mount", f"type=bind,src={mount_source(BOOT_SCRIPT)},dst=/wb/victim_boot.py,readonly",
                "--mount", f"type=bind,src={mark_dir},dst=/wb/mark"]
    command = ["python", "/wb/victim_boot.py", "/work/victim.py"] if boot else ["python", "/work/victim.py"]
    argv = ["run", "-d", "--name", n.browser, *n.label, "--network", n.network, "--user", "pwuser",
            *HARDENING, *BROWSER_LIMITS, "-e", "HOME=/home/pwuser", "--env-file", str(env_file),
            "--mount", f"type=bind,src={mount_source(spec.script)},dst=/work/victim.py,readonly", *boot,
            image, *command]
    rc, timed_out = run_and_wait(n.browser, argv, spec.timeout)
    logs = docker("logs", "--tail", str(VICTIM_LOG_LINES), n.browser)
    alive = container_state(n.receiver, "Running") == "true"
    forwarder_ok = container_state(n.forwarder, "Running") == "true"
    docker("stop", "-t", "5", n.forwarder)
    connections = read_connections(fwd_log)
    visited = _visited(connections, n.attacker if spec.attack_page is not None else None)
    r = docker("rm", "-f", n.receiver)  # stopped before its log is read
    if r.rc != 0:
        raise SandboxError(Code.RECEIVER, f"cannot stop the receiver: {r.err.strip()[-200:]}")
    log_file = run_dir.canary_log(log_dir)
    if not log_file.exists():
        raise SandboxError(Code.RECEIVER_LOG, "the receiver log is missing")
    try:
        entries = receiver.ReceivedLine.read(log_file)
    except ValueError:
        raise SandboxError(Code.RECEIVER_LOG, "the receiver log is not JSON lines") from None
    canary_set = mark_dir is not None and _held(mark_dir / HELD_FILE)
    return VictimRun(rc, timed_out, (logs.out + logs.err)[-VICTIM_TAIL:], entries, alive, visited,
                     forwarder_ok, connections, canary_set)


def _held(path: Path) -> bool:
    try:
        return path.read_text(encoding="utf-8").strip() == "yes"
    except OSError:
        return False  # no verdict (killed, crashed): not held


def canary_env(spec: VictimSpec) -> dict[str, str]:
    if spec.canary is None:
        return {}
    return {"WB_CANARY": spec.canary, "WB_CANARY_URLS": " ".join(spec.canary_urls), "WB_CANARY_MARK": "/wb/mark"}


def run_victim(project: docker_compose.Project, forward: Forward, spec: VictimSpec, run_dir: RunDir) -> VictimRun:
    n = Names(uuid.uuid4().hex[:10], project.name)
    env = {**spec.env, "TARGET": target_url(forward.scheme), **canary_env(spec)}
    check_env_values(env)
    image = browser_image()  # possibly a long build: before the session's network is open
    env_file = run_dir.victim_env(n.run_id)
    # pages and payloads only the victim's browser may see; `RunDir.remove_raw` is the backstop
    private = (run_dir.victim_receiver(n.run_id), run_dir.attacker_site(n.run_id), run_dir.canary_mark(n.run_id))
    with sandbox_session(n, env_file, env, (n.browser, n.receiver, n.attacker, n.forwarder), private):
        return _session(project, forward, spec, run_dir, n, env_file, image)
