import fcntl
import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from vcw.utils import proc
from vcw.utils.errors import Code, CodedError
from vcw.utils.settings import get_settings

_SHA = re.compile(r"[0-9a-f]{40}")


class SourceError(CodedError, RuntimeError):
    pass


_LOCKS: dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


@contextmanager
def _repo_lock(path: Path):
    with _LOCKS_GUARD:
        lock = _LOCKS.setdefault(str(path), threading.Lock())
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path.with_name(path.name + ".lock"), "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)


FROM_PACKS = "from-packs"  # in a repository made from release packs: it has no upstream to fetch what it lacks


@dataclass(frozen=True)
class Mirror:
    """A bare mirror of an application's repository in the cache, cloned once and read by many."""
    path: Path

    @classmethod
    def of(cls, repo: str, cache: Optional[Path] = None, timeout: float = 1800, pack: Optional[Path] = None) -> "Mirror":
        """The repository, cloned once into the cache and reused. With `pack`, it is built from that file and
        nothing is fetched from upstream."""
        path = Path(cache or get_settings().paths.repo_cache) / (hashlib.sha256(repo.encode()).hexdigest()[:16] + ".git")
        if path.is_dir() and not cls._lacks(path, pack):
            return cls(path)
        with _repo_lock(path):
            if path.is_dir():  # another caller finished the clone while we waited
                if pack is not None and cls._lacks(path, pack):
                    r = cls._add_pack(pack, path, timeout)
                    if r.rc != 0:
                        raise SourceError(Code.CLONE, r.err.strip()[-300:])
                return cls(path)
            tmp = path.with_name(f"{path.name}.tmp-{uuid.uuid4().hex}")
            r = cls._unpack(pack, tmp, timeout) if pack is not None else \
                proc.run(["git", "clone", "--quiet", "--mirror", "--", repo, str(tmp)], timeout=timeout)
            if r.rc != 0:
                shutil.rmtree(tmp, ignore_errors=True)
                raise SourceError(Code.CLONE, r.err.strip()[-300:])
            os.replace(tmp, path)  # atomic: a half-finished clone never looks like a mirror
        return cls(path)

    @staticmethod
    def _inside(repo: Path, pack: Path) -> Path:
        return repo / "objects" / "pack" / f"pack-{pack.stem}.pack"

    @staticmethod
    def _add_pack(pack: Path, repo: Path, timeout: float) -> proc.Result:
        partial = Mirror._inside(repo, pack).with_suffix(".partial")
        shutil.copyfile(pack, partial)
        os.replace(partial, Mirror._inside(repo, pack))  # git reads a pack only once its index is beside it
        return proc.run(["git", "-C", str(repo), "index-pack", str(Mirror._inside(repo, pack))], timeout=timeout)

    @staticmethod
    def _unpack(pack: Path, dest: Path, timeout: float) -> proc.Result:
        """A bare repository holding the pack's objects and nothing else: no remote, no branch, no history."""
        made = proc.run(["git", "init", "--quiet", "--bare", str(dest)], timeout=timeout)
        if made.rc != 0:
            return made
        (dest / FROM_PACKS).touch()
        return Mirror._add_pack(pack, dest, timeout)

    @staticmethod
    def _lacks(repo: Path, pack: Optional[Path]) -> bool:
        """A repository made from an earlier release's pack does not hold what a later release reads."""
        return pack is not None and (repo / FROM_PACKS).is_file() and not Mirror._inside(repo, pack).is_file()

    def git(self, *args: str, timeout: float = 300) -> str:
        r = proc.run(["git", "-C", str(self.path), *args], timeout=timeout)
        if r.rc != 0:
            raise SourceError(Code.GIT, f"git {args[0]}: {r.err.strip()[-300:]}")
        return r.out

    def _rev(self, commit: str) -> Optional[str]:
        r = proc.run(["git", "-C", str(self.path), "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}"],
                     timeout=60)
        return r.out.strip() if r.rc == 0 and _SHA.fullmatch(r.out.strip()) else None

    def resolve(self, commit: str, timeout: float = 1800) -> str:
        found = self._rev(commit)
        if found:
            return found
        with _repo_lock(self.path):
            found = self._rev(commit)
            if not found:
                self.git("fetch", "--quiet", "--prune", "origin", timeout=timeout)
                found = self._rev(commit)
        if not found:
            raise SourceError(Code.NO_COMMIT, f"{commit} not in the repository")
        return found

    def tree_of(self, commit: str) -> str:
        return self.git("rev-parse", f"{commit}^{{tree}}").strip()

    def first_parent(self, fix: str) -> str:
        r = proc.run(["git", "-C", str(self.path), "rev-parse", "--verify", "--quiet", f"{fix}^1"], timeout=60)
        if r.rc != 0 or not _SHA.fullmatch(r.out.strip()):
            raise SourceError(Code.NO_PARENT, f"{fix} has no parent")
        return r.out.strip()

    def export(self, commit: str, dest: Path, timeout: float = 900) -> tuple[str, ...]:
        """Returns the links left out: one to an absolute path or out of `dest` would point at host files. Any other refused
        entry fails the export."""
        dest = Path(dest)
        skipped = []

        def links_inside(member: tarfile.TarInfo, path: str) -> Optional[tarfile.TarInfo]:
            try:
                return tarfile.data_filter(member, path)
            except (tarfile.AbsoluteLinkError, tarfile.LinkOutsideDestinationError):
                skipped.append(member.name)
                return None

        dest.mkdir(parents=True, exist_ok=False)
        errf = tempfile.TemporaryFile()  # not a pipe: unread stderr could fill it and stall git while we extract
        archive = subprocess.Popen(["git", "-C", str(self.path), "archive", "--format=tar", commit],
                                   stdout=subprocess.PIPE, stderr=errf, stdin=subprocess.DEVNULL)
        timer = threading.Timer(timeout, archive.kill)
        timer.start()
        try:
            with tarfile.open(fileobj=archive.stdout, mode="r|") as tar:
                tar.extractall(dest, filter=links_inside)
            archive.wait()
            errf.seek(0)
            err = errf.read().decode("utf-8", "replace")
            if archive.wait() != 0:
                raise SourceError(Code.EXPORT, f"git archive {commit}: {err.strip()[-300:]}")
        except (tarfile.TarError, OSError) as e:
            archive.kill()
            raise SourceError(Code.EXPORT, f"{commit}: {e}") from None
        finally:
            timer.cancel()
            archive.wait()
            errf.close()
        return tuple(skipped)
