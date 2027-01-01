import shutil
from pathlib import Path

from vcw.core.oracle.sandbox.containers import helper_ref
from vcw.utils import docker_compose
from vcw.utils.errors import Code, CodedError
from vcw.utils.files import fresh_mtimes


class StageError(CodedError, RuntimeError):
    pass


def stage(work_dir: Path, source_dir: str, dest: Path) -> Path:
    """The compose project directory of one build: the task's files and nothing else. A build from the
    application's source adds it under `source_dir`, which is why the name must be free here."""
    dest = Path(dest)
    if dest.exists():
        raise StageError(Code.STAGE_EXISTS, str(dest))
    shutil.copytree(work_dir, dest, symlinks=True)  # links stay links, never what they point at
    src = dest / source_dir
    if src.exists() or src.is_symlink():
        raise StageError(Code.SOURCE_DIR_TAKEN, f"the work dir already has {source_dir}/")
    fresh_mtimes(dest)
    return dest


# BuildKit re-sends only files whose size or mtime changed, and `git archive` stamps the commit time


# containers may leave root-owned files in bind-mounted parts of the stage
def remove_stage(dest: Path) -> None:
    dest = Path(dest)
    if not dest.exists():
        return
    try:
        shutil.rmtree(dest)
        return
    except OSError:
        pass
    r = docker_compose.docker("run", "--rm", "--network", "none", "-v", f"{dest.resolve()}:/stage", helper_ref(),
                              "find", "/stage", "-mindepth", "1", "-delete", timeout=300)
    if r.rc != 0:
        raise StageError(Code.STAGE_CLEANUP, r.err.strip()[-300:])
    shutil.rmtree(dest)
