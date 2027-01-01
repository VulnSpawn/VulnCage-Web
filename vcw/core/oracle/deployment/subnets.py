import contextlib
import fcntl
import ipaddress
import os
import stat
import threading
import time
from pathlib import Path
from typing import Iterable, Iterator

import yaml

from vcw.utils import docker_compose
from vcw.utils.errors import Code, CodedError
from vcw.utils.settings import get_settings


def subnets_of_file(compose_file: Path) -> list[str]:
    return docker_compose.fixed_subnets(yaml.safe_load(Path(compose_file).read_text(encoding="utf-8")) or {})


WAIT_FREE_S = 1800  # how long a run waits for a network outside the lock to give its subnet back
POLL_S = 10
LOCK_FILE = "pinned.lock"


class SubnetBusy(CodedError, RuntimeError):
    def __init__(self, detail: str):
        super().__init__(Code.SUBNET_BUSY, detail)


# Network name prefixes of the calling agent's own environments. Empty unless a caller holds `own_networks`, which
# the task-making side does around a wait; `wait_free` then fails at once instead of waiting for a network only
# that caller could take down.
_OWN: set[str] = set()
_OWN_LOCK = threading.Lock()


@contextlib.contextmanager
def own_networks(prefix: str) -> Iterator[None]:
    with _OWN_LOCK:
        _OWN.add(prefix)
    try:
        yield
    finally:
        with _OWN_LOCK:
            _OWN.discard(prefix)


def _own(busy: dict[str, str]) -> dict[str, str]:
    with _OWN_LOCK:
        prefixes = tuple(_OWN)
    return {n: s for n, s in busy.items() if prefixes and n.startswith(prefixes)}


def _listed(*args: str) -> str:
    r = docker_compose.docker("network", *args)
    if r.rc != 0:
        raise SubnetBusy(f"docker network {args[0]} failed, so no subnet is known to be free: {r.err.strip()[-200:]}")
    return r.out


def networks_on(subnets: Iterable[str]) -> dict[str, str]:
    """Each docker network whose pool overlaps one of `subnets`, with that pool."""
    wanted = [ipaddress.ip_network(s, strict=False) for s in subnets]
    ids = _listed("ls", "-q").split() if wanted else []
    if not ids:
        return {}
    found = {}
    pools_by_name = _listed("inspect", *ids, "--format", "{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}")
    for line in pools_by_name.splitlines():
        name, *pools = line.split()
        for pool in pools:
            net = ipaddress.ip_network(pool, strict=False)
            if any(net.version == w.version and net.overlaps(w) for w in wanted):
                found[name] = pool
    return found


def wait_free(subnets: Iterable[str], max_wait_s: float = WAIT_FREE_S, poll_s: float = POLL_S) -> None:
    subnets = list(subnets)
    deadline = time.monotonic() + max_wait_s
    while True:
        busy = networks_on(subnets)
        if not busy:
            return
        mine = _own(busy)
        if mine:
            projects = sorted({n.rsplit("_", 1)[0] for n in mine})
            raise SubnetBusy(f"subnets held by your own environment's networks {mine}: take them down (e.g. "
                             f"`docker compose -p {projects[0]} down`) and run the check again")
        if time.monotonic() >= deadline:
            raise SubnetBusy(f"subnets still held by other networks after {max_wait_s:.0f}s: {busy}")
        time.sleep(poll_s)


def lock_file() -> Path:
    """The host-wide lock shared by every OS user, as docker's address pools are. Follows no link and checks the
    directory's mode, so no user can point it at another's file."""
    lock_dir = get_settings().paths.subnet_locks
    try:
        lock_dir.mkdir(parents=True)
    except FileExistsError:
        pass
    except OSError as e:
        raise SubnetBusy(f"{lock_dir}: the subnet lock's directory cannot be made ({e.strerror})") from None
    else:
        lock_dir.chmod(0o1777)  # this run's own new directory; umask cleared the bits that let a second user in
    mode = os.lstat(lock_dir).st_mode  # lstat: a symlink here is not the directory it points at
    # Shared with other OS users means they can replace what is in it, so it needs the sticky bit, as /tmp has it.
    # A directory only its owner can write needs none, which is how a private paths.subnet_locks stays usable.
    if not stat.S_ISDIR(mode) or (mode & 0o022 and not mode & stat.S_ISVTX):
        raise SubnetBusy(f"{lock_dir}: the subnet lock's directory must be a directory, and one other OS users can "
                         f"write needs the sticky bit, as /tmp has it (mode 1777); this one is "
                         f"{stat.filemode(mode)}, so another user may have put it there. Remove it, or set "
                         f"paths.subnet_locks to a directory of your own")
    return lock_dir / LOCK_FILE


def open_lock(path: Path) -> int:
    """The lock file, open for `flock` alone: never through a symlink, never truncated (the lock has no contents)
    and never chmod'd unless this run is what created it."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o666)
    except FileExistsError:
        try:  # a symlink here is ELOOP, not the file it points at
            return os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            raise SubnetBusy(f"{path}: the subnet lock cannot be opened ({e.strerror}); it must be a plain file "
                             f"every OS user of this host can write, not a link") from None
    except OSError as e:
        raise SubnetBusy(f"{path}: the subnet lock cannot be made ({e.strerror})") from None
    os.fchmod(fd, 0o666)  # umask clears the bits that let a second OS user take the same lock
    return fd


@contextlib.contextmanager
def hold(subnets: Iterable[str]) -> Iterator[None]:
    """Docker refuses overlapping pools, and two pinned subnets can overlap without being equal: runs that pin any
    subnet take one lock, one at a time."""
    subnets = sorted(set(subnets))
    if not subnets:
        yield
        return
    fd = open_lock(lock_file())
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            wait_free(subnets)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
