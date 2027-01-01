import os
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional

from vcw.cli.auditor.agents import TOOLS
from vcw.utils.errors import HostError, VcwError
from vcw.utils.proc import CommandError
from vcw.utils.proc import run as sh

DOCKERFILE = Path(__file__).resolve().parent / "runner" / "Dockerfile"  # runner/, beside this file
DAEMON_IMAGE = "docker:27-dind"
DAEMON_ADDR = "127.0.0.1"  # the agent shares the daemon's network namespace, so its loopback is all it needs
AGENT_UID = 1000
HOME = "/home/node"
DAEMON_LIMITS, AGENT_LIMITS = ("64g", 16), ("16g", 8)


class RunError(VcwError):
    pass


def image() -> str:
    return "vcw-agent:" + "-".join(f"{t.name}-{t.version}" for t in TOOLS.values())


def build_image() -> str:
    tag = image()
    if sh(["docker", "image", "inspect", tag], timeout=60).rc != 0:
        r = sh(["docker", "build", "-t", tag, "-f", str(DOCKERFILE),
                *[a for t in TOOLS.values() for a in ("--build-arg", f"{t.build_arg}={t.version}")],
                str(DOCKERFILE.parent)], timeout=1800)
        if r.rc != 0:
            raise RunError(f"building {tag} failed: {r.err.strip()[-500:]}")
    return tag


def _wait_daemon(name: str, timeout_s: int = 120) -> None:
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        if sh(["docker", "exec", name, "docker", "info"], timeout=30).rc == 0:
            return
        time.sleep(2)
    raise RunError(f"{name}: the agent's Docker daemon did not come up")


def _must(argv: list[str]) -> None:
    r = sh(argv, timeout=300)
    if r.rc != 0:
        raise RunError(f"{' '.join(argv[:3])} failed: {r.err.strip()[-300:]}")


@dataclass(frozen=True)
class AgentResult:
    """What one run of the agent came to: the tool's exit code, whether the time limit ended it, and the tag
    every container and network of that run carries."""
    rc: Optional[int]
    timed_out: bool
    tag: str


@dataclass(frozen=True)
class Sandbox:
    """A run's own Docker daemon and the agent's box, which shares its network namespace. `started` brings them up
    and always takes them down."""
    tag: str
    work: Path

    @classmethod
    @contextmanager
    def started(cls, work: Path) -> Iterator["Sandbox"]:
        sandbox = cls("vcw-run-" + uuid.uuid4().hex[:8], work)
        try:
            sandbox._start_daemon()
            yield sandbox
        finally:
            sandbox._remove()

    @property
    def daemon(self) -> str:
        return f"{self.tag}-dind"

    @property
    def box(self) -> str:
        return f"{self.tag}-agent"

    @property
    def _label(self) -> list[str]:
        return ["--label", f"vcw.run={self.tag}"]

    @property
    def _mount(self) -> list[str]:
        return ["--mount", f"type=bind,src={self.work},dst=/work"]

    def _start_daemon(self) -> None:
        cpus = os.cpu_count() or 1
        _must(["docker", "network", "create", *self._label, self.tag])
        # The daemon has no TLS and no authentication, so it answers on the loopback of its own network namespace
        # only: the agent shares that namespace (--network container: below) and reaches it, while nothing else on
        # this host can. dockerd is named explicitly because the image's entrypoint prepends its own
        # --host=tcp://0.0.0.0:2375 to any argument that starts with '-', which would publish it on the bridge.
        _must(["docker", "run", "-d", "--privileged", "--name", self.daemon, *self._label, "--network", self.tag,
               "-e", "DOCKER_TLS_CERTDIR=", "--memory", DAEMON_LIMITS[0], "--cpus", str(min(DAEMON_LIMITS[1], cpus)),
               *self._mount, DAEMON_IMAGE, "dockerd", "--host=unix:///var/run/docker.sock",
               f"--host=tcp://{DAEMON_ADDR}:2375"])
        _wait_daemon(self.daemon)

    def run(self, argv: list[str], secret: dict[str, str], out: Path, timeout_min: int) -> AgentResult:
        """The agent itself, its transcript and its standard error written into `out`."""
        cpus = os.cpu_count() or 1
        # written out: these are for the container, and this host's docker client must not take them as its own
        plain = {"HOME": HOME, "DOCKER_HOST": "tcp://localhost:2375", "DISABLE_TELEMETRY": "1",
                 "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}
        run_argv = ["docker", "run", "--name", self.box, *self._label, "--network", f"container:{self.daemon}",
                    "--memory", AGENT_LIMITS[0], "--cpus", str(min(AGENT_LIMITS[1], cpus)), *self._mount,
                    *[a for k, v in plain.items() for a in ("-e", f"{k}={v}")],
                    *[a for k in secret for a in ("-e", k)],  # the key by name only: its value comes from the env
                    image(), *argv]
        with open(out / "transcript.jsonl", "w", encoding="utf-8") as stream, open(out / "stderr.log", "w") as err:
            proc = subprocess.Popen(run_argv, stdout=stream, stderr=err, env={**os.environ, **secret})
            try:
                return AgentResult(proc.wait(timeout=timeout_min * 60), False, self.tag)
            except subprocess.TimeoutExpired:
                sh(["docker", "kill", self.box], timeout=60)
                return AgentResult(proc.wait(), True, self.tag)

    def _remove(self) -> None:
        """Remove everything the run created, each step tried whatever the others did; whatever is left is printed."""
        left = []
        for argv, timeout in ((["docker", "rm", "-f", "-v", self.box], 120),
                              (["docker", "rm", "-f", "-v", self.daemon], 120),
                              (["docker", "network", "rm", self.tag], 60)):
            try:
                r = sh(argv, timeout=timeout)
                if r.rc != 0:
                    left.append(f"{argv[-1]}: {r.err.strip()[-200:] or f'exit {r.rc}'}")
            except (HostError, OSError, CommandError) as e:
                left.append(f"{argv[-1]}: {e}")
        if left:
            print(f"vcw run: could not remove {len(left)} of this run's 3 objects; remove them by hand "
                  f"(`docker ps -aq --filter label=vcw.run={self.tag}`):\n  " + "\n  ".join(left), file=sys.stderr)
