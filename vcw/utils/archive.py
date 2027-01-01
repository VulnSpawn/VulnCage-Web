import errno
import gzip
import multiprocessing
import os
import resource
import tarfile
import zlib
from multiprocessing.connection import Connection
from pathlib import Path, PurePosixPath

from vcw.utils.errors import InputError

MAX_FILES = 2000
MAX_BYTES = 200 * 1024 * 1024  # unpacked
CHUNK = 1 << 20
MAX_MEMORY = 512 * 1024 * 1024  # of the process `unpack_apart` unpacks in
UNPACK_TIMEOUT_S = 300
HOST_ERRORS = (errno.ENOSPC, errno.EDQUOT, errno.EIO)  # the disk's, not the archive's


class ArchiveError(InputError):
    """The archive is not one this package unpacks; the message says why."""


def pack(src: Path, dest: Path, skip: tuple[str, ...] = ()) -> Path:
    """`src`'s plain files and directories into the archive `dest`, by their paths under `src`. Symbolic links
    are left out (they would point at this host), and so is every directory named in `skip`."""
    src = Path(src)
    with tarfile.open(dest, "w:gz") as tar:
        for here, dirs, files in os.walk(src):  # does not walk into linked directories
            dirs[:] = sorted(d for d in dirs if d not in skip and not (Path(here) / d).is_symlink())
            for name in [*dirs, *sorted(files)]:
                p = Path(here) / name
                if not p.is_symlink() and (p.is_file() or p.is_dir()):
                    tar.add(p, arcname=str(p.relative_to(src)), recursive=False)
    return Path(dest)


def _target(dest: Path, name: str) -> Path:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ArchiveError(f"{name!r}: not a path inside the archive")
    return dest.joinpath(*path.parts)


def unpack(archive: Path, dest: Path, max_files: int = MAX_FILES, max_bytes: int = MAX_BYTES) -> Path:
    """The archive's files into the new directory `dest`. Raises ArchiveError for a link or a special file, a path
    outside `dest`, too many entries or too many bytes; what was written until then is the caller's to remove."""
    dest = Path(dest)
    dest.mkdir(parents=True)
    count = written = 0
    try:
        with tarfile.open(archive, "r:gz") as tar:
            for member in tar:
                count += 1
                if count > max_files:
                    raise ArchiveError(f"more than {max_files} entries")
                target = _target(dest, member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise ArchiveError(f"{member.name!r}: only plain files and directories are accepted")
                target.parent.mkdir(parents=True, exist_ok=True)
                data = tar.extractfile(member)
                if data is None:  # isfile() above, so tarfile gives a reader unless the archive is broken
                    raise ArchiveError(f"{member.name!r}: cannot be read from the archive")
                with data, open(target, "wb") as out:
                    while chunk := data.read(CHUNK):
                        written += len(chunk)
                        if written > max_bytes:  # counted as read, whatever the header claims
                            raise ArchiveError(f"more than {max_bytes} bytes unpacked")
                        out.write(chunk)
                target.chmod(0o755 if member.mode & 0o100 else 0o644)
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, zlib.error) as e:
        raise ArchiveError(f"not a readable .tar.gz archive ({e})") from e
    except OSError as e:  # a file where a directory is needed, a name too long: the archive's own contradictions
        if e.errno in HOST_ERRORS:
            raise
        raise ArchiveError(f"an entry cannot be written ({e.strerror})") from e
    return dest


def _unpack_limited(archive: Path, dest: Path, max_memory: int, outcome: Connection) -> None:
    resource.setrlimit(resource.RLIMIT_AS, (max_memory, max_memory))
    try:
        unpack(archive, dest)
        outcome.send(None)
    except (ArchiveError, MemoryError) as e:
        outcome.send(ArchiveError(str(e) or "the archive cannot be read within the memory limit"))
    except Exception as e:  # the host's: a full disk, a failing one
        outcome.send(OSError(f"unpacking failed on this host ({type(e).__name__}: {e})"))


def unpack_apart(archive: Path, dest: Path, max_memory: int = MAX_MEMORY) -> Path:
    """`unpack` in a separate process capped at `max_memory` bytes. Raises like `unpack`: ArchiveError for the
    archive's faults, OSError for the host's."""
    ctx = multiprocessing.get_context("spawn")  # not fork: the server has threads, and a fork copies its memory
    receive, send = ctx.Pipe(duplex=False)
    child = ctx.Process(target=_unpack_limited, args=(Path(archive), Path(dest), max_memory, send))
    child.start()
    send.close()
    try:  # read before joining: a long refusal would block the child's send until it is read
        if not receive.poll(UNPACK_TIMEOUT_S):
            raise ArchiveError(f"not unpacked within {UNPACK_TIMEOUT_S}s")
        failure = receive.recv()
    except EOFError:  # killed or out of memory: the reader was made to allocate more than it may
        raise ArchiveError("the archive cannot be read within the memory limit") from None
    finally:
        child.kill()
        child.join()
    if failure is not None:
        raise failure
    return Path(dest)
