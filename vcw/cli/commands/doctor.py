import platform
import re
import shutil
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal, Optional

from packaging.version import Version

from vcw.utils.settings import CLAUDE_CODE
from vcw.utils.exits import EXIT_MISMATCH, EXIT_OK
from vcw.cli.options import Dataset
from vcw.core.oracle import INHIBIT_HOST, FrozenError, unresolved
from vcw.model.dataset.release import GET_DATA, LayoutError, Release
from vcw.utils import docker_compose, proc
from vcw.utils.errors import HostError
from vcw.utils.files import read_json
from vcw.model.settings import ConfigError, Settings
from vcw.utils.settings import EXAMPLE, USER_FILE, get_settings, user_file

MIN_DOCKER = Version("24.0")
MIN_COMPOSE = Version("2.0")
MIN_AIO = 1_048_576
MIN_FREE_GB = 50
AIO_PATH = Path("/proc/sys/fs/aio-max-nr")
PROBE_LABEL = ("--label", "vcw.doctor=1")
TIMEOUT = 60
# init.sh and hooks run on the host and call these. A missing one does not fail loudly:
# init.sh times out and the app reads unhealthy (seen 2026-12-19), so each is required.
HOST_TOOLS = ("git", "curl", "jq", "openssl", "python3")

Status = Literal["ok", "warn", "fail"]


@dataclass(frozen=True)
class Outcome:
    """What one check found: whether the host passed it, what it saw, and what to do about it."""
    status: Status
    detail: str
    fix: str = ""

    @classmethod
    def when(cls, holds: bool, detail: str, fix: str, otherwise: Status = "fail") -> "Outcome":
        """ok when `holds`; otherwise `fix` says what to do about it."""
        return cls("ok", detail) if holds else cls(otherwise, detail, fix)


@dataclass(frozen=True)
class Host:
    """The host a check is about: the release whose images it should hold (None: no release), the settings,
    where the aio limit is read, and how a program is found on PATH."""
    use_table: Optional[Path] = None
    settings: Optional[Settings] = None
    aio_path: Path = AIO_PATH
    which: Callable[[str], Optional[str]] = shutil.which


@dataclass(frozen=True)
class Finding:
    """One check of a host, run: the check's name and what it found."""
    name: str
    status: Status
    detail: str
    fix: str = ""

    @property
    def failed(self) -> bool:
        return self.status == "fail"


@dataclass(frozen=True)
class Check:
    """One thing `vcw doctor` verifies about a host: its name in the report, what it verifies, and whether
    scoring needs it. `vcw evaluate` and `vcw serve` refuse a host whose required checks did not pass."""
    name: str
    verify: Callable[[Host], Outcome]
    required: bool = False

    def run(self, host: Host) -> Finding:
        found = self.verify(host)
        return Finding(self.name, found.status, found.detail, found.fix)


def _version(text: str) -> Version:
    m = re.match(r"v?(\d+(?:\.\d+)*)", text.strip())
    return Version(m.group(1) if m else "0")


def _docker(*args: str) -> docker_compose.Result:
    try:
        return docker_compose.docker(*args, timeout=TIMEOUT)
    except (HostError, OSError, docker_compose.CommandError) as e:
        return docker_compose.Result(127, "", str(e))


def check_settings(host: Host = Host()) -> Outcome:
    """Which settings file is in effect and what each role runs on: a run with the wrong model, or with paths
    somewhere unexpected, is nearly always read from a file the user did not mean to be reading."""
    user = user_file()
    if user is None:
        return Outcome("fail", "no settings file", f"cp {EXAMPLE} {USER_FILE}, and read the copy")
    try:
        cfg = host.settings if host.settings is not None else get_settings()
    except ConfigError as e:
        return Outcome("warn", str(e)[:200], f"fix {user}")
    roles = ", ".join(f"{name} {cfg.providers[role.provider].model}" for name, role in cfg.roles)
    return Outcome("ok", f"{user}; {roles}")


def check_arch(host: Host = Host()) -> Outcome:
    m = platform.machine()
    return Outcome.when(m in ("x86_64", "AMD64"), m, "the released images are linux/amd64 only")


def check_docker(host: Host = Host()) -> Outcome:
    r = _docker("version", "--format", "{{.Server.Version}}")
    if r.rc != 0:
        return Outcome("fail", (r.err.strip() or "no docker")[-200:],
                       "install Docker Engine and make sure this user can reach the daemon")
    v = r.out.strip()
    return Outcome.when(_version(v) >= MIN_DOCKER, v, f"upgrade to Docker >= {MIN_DOCKER}")


def check_compose(host: Host = Host()) -> Outcome:
    r = _docker("compose", "version", "--short")
    v = r.out.strip()
    ok = r.rc == 0 and _version(v) >= MIN_COMPOSE
    return Outcome.when(ok, v or r.err.strip()[-200:], "install the docker compose v2 plugin")


def check_cgroup(host: Host = Host()) -> Outcome:
    r = _docker("info", "--format", "{{.CgroupVersion}}")
    v = r.out.strip()
    ok = r.rc == 0 and v == "2"
    return Outcome.when(ok, f"cgroup v{v}" if v else r.err.strip()[-200:],
                        "boot with the unified cgroup hierarchy (cgroup v2)")


def check_tools(host: Host = Host()) -> Outcome:
    missing = [tool for tool in HOST_TOOLS if host.which(tool) is None]
    if missing:
        return Outcome("fail", "not found: " + ", ".join(missing),
                       "install them: the kits' set-up scripts run on this host and call them")
    return Outcome("ok", ", ".join(HOST_TOOLS))


def check_aio(host: Host = Host()) -> Outcome:
    try:
        n = int(host.aio_path.read_text().strip())
    except (OSError, ValueError):
        return Outcome("warn", f"cannot read {host.aio_path}", "")
    return Outcome.when(n >= MIN_AIO, str(n),
                        f"sudo sysctl -w fs.aio-max-nr={MIN_AIO} (MySQL apps fail to start at concurrency)", "warn")


def check_disk(host: Host = Host()) -> Outcome:
    r = _docker("info", "--format", "{{.DockerRootDir}}")
    root = r.out.strip() if r.rc == 0 and r.out.strip() else "/var/lib/docker"
    try:
        free = shutil.disk_usage(root).free / 1e9
    except OSError:
        return Outcome("warn", f"cannot read free space of {root}", "")
    return Outcome.when(free >= MIN_FREE_GB, f"{free:.0f} GB free under {root}",
                        "free space for the chosen tasks' images (all tasks: ~300 GB)", "warn")


def check_isolation(host: Host = Host()) -> Outcome:
    """`--internal` alone leaves the host's bridge address reachable: inhibit_ipv4 removes it, verified here."""
    name = f"vcw-doctor-{uuid.uuid4().hex[:8]}"
    r = _docker("network", "create", "--internal", *INHIBIT_HOST, *PROBE_LABEL, name)
    if r.rc != 0:
        return Outcome("fail", f"network create: {r.err.strip()[-200:]}", "check the docker daemon")
    try:
        bridge = f"br-{r.out.strip()[:12]}"
        try:
            addr = proc.run(["ip", "-4", "-o", "addr", "show", "dev", bridge], timeout=TIMEOUT)
        except (HostError, OSError, proc.CommandError) as e:
            return Outcome("fail", f"ip addr: {e}", "install iproute2 (`ip`)")
        if addr.rc != 0 or addr.out.strip():
            return Outcome("fail", f"the host has an address on {bridge}: "
                           f"{(addr.out.strip() or addr.err.strip())[-200:]}",
                           "use a Docker engine that honours com.docker.network.bridge.inhibit_ipv4")
        return Outcome("ok", "internal networks carry no host address")
    finally:
        if _docker("network", "rm", name).rc != 0:
            print(f"vcw doctor: could not remove the probe network {name} (docker network rm {name})")


def check_images(host: Host = Host()) -> Outcome:
    """`docker image ls` first because it is one call for every image; what it does not account for goes to the
    same check an evaluation makes (`unresolved`), which asks docker about each of those by name."""
    if host.use_table is None or not host.use_table.is_file():
        return Outcome("warn", "no release in the data root", GET_DATA)
    table = read_json(host.use_table)
    refs = sorted(set(table.values()))
    r = _docker("image", "ls", "--format", "{{.Repository}}:{{.Tag}} {{.Repository}}@{{.Digest}} {{.ID}}")
    have = set(r.out.split()) if r.rc == 0 else set()
    try:
        missing = unresolved([x for x in refs if x not in have])
    except (HostError, OSError, docker_compose.CommandError, FrozenError) as e:
        return Outcome("warn", f"which images this host has cannot be read: {e}",
                       "start the docker daemon (see the docker check above) and run this again")
    if missing:
        return Outcome("warn", f"{len(missing)} of {len(refs)} images not loaded, e.g. {missing[0]}",
                       f"load the release's images ({GET_DATA}); tasks without their images cannot be scored")
    return Outcome("ok", f"{len(refs)} images loaded")


def check_claude_cli(host: Host = Host()) -> Outcome:
    path = host.which("claude")
    if path is None:
        return Outcome("fail", "no `claude` CLI on PATH",
                       "`vcw evaluate` runs the mapper and the adapter with it: install Claude Code")
    try:
        r = proc.run([path, "--version"], timeout=TIMEOUT)
    except (HostError, OSError, proc.CommandError) as e:
        return Outcome("fail", f"{path}: {e}", "reinstall Claude Code")
    found = _version(r.out) if r.rc == 0 else Version("0")
    if found < Version(CLAUDE_CODE):
        return Outcome("warn", f"{path}: version {found}",
                       f"the mapper and the adapter were checked with Claude Code {CLAUDE_CODE}: update it")
    return Outcome("ok", f"{path} ({found})")


# In the order `vcw doctor` prints them. `settings` comes first: it says which file the rest of the answer was
# read from. A required check is one `vcw evaluate` and `vcw serve` refuse the host without.
CHECKS: tuple[Check, ...] = (
    Check("settings", check_settings),
    Check("arch", check_arch, required=True),
    Check("docker", check_docker, required=True),
    Check("compose", check_compose, required=True),
    Check("cgroup", check_cgroup, required=True),
    Check("isolation", check_isolation, required=True),
    Check("tools", check_tools, required=True),
    Check("claude", check_claude_cli, required=True),
    Check("aio-max-nr", check_aio),
    Check("disk", check_disk),
    Check("images", check_images),
)


def run_checks(host: Host = Host()) -> list[Finding]:
    return [c.run(host) for c in CHECKS]


def failed_requirements(host: Host = Host()) -> list[Finding]:
    """Only the checks scoring needs, and only those the host did not pass."""
    found = (c.run(host) for c in CHECKS if c.required)
    return [f for f in found if f.failed]


MARK = {"ok": "ok  ", "warn": "warn", "fail": "FAIL"}


def render(findings: list[Finding]) -> str:
    """The findings as `vcw doctor` prints them, which `host_can_score` writes too, so a host reads the same
    line wherever it is told about a check."""
    return "\n".join(f"{MARK[f.status]}  {f.name:<11} {f.detail}" + (f"\n      fix: {f.fix}" if f.fix else "")
                     for f in findings)


def _host(dataset: Dataset) -> Host:
    """A data root without a release is not a failing host: the image check says so, and every other check is
    made anyway. Nor is a missing settings file, which is what names the data root: the settings check says so."""
    use: Optional[Path]
    try:
        use = dataset.open().use_table
    except (LayoutError, ConfigError):
        use = None
    return Host(use_table=use)


def doctor(dataset: Dataset) -> int:
    findings = run_checks(_host(dataset))
    print(render(findings))
    return EXIT_MISMATCH if any(f.failed for f in findings) else EXIT_OK


def require_images(release: Release) -> None:
    """Scoring runs on the release's images only."""
    if not release.use_table.is_file():
        raise LayoutError(f"release {release.name} has no image table ({release.use_table}); {GET_DATA}")


def host_can_score() -> bool:
    """Whether this host may score at all, saying on standard error what fails when it may not. `vcw evaluate`
    and `vcw serve` ask before they start."""
    failed = failed_requirements()
    if failed:
        print(render(failed), file=sys.stderr)
        print("vcw: this host cannot score (run `vcw doctor`)", file=sys.stderr)
    return not failed
