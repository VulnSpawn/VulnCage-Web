from typing import TYPE_CHECKING, Optional

from vcw.core.oracle.planting.planter import (
    ABSENT_MARK,
    ABSENT_RC,
    VERIFIER_DIR,
    Ctx,
    Observation,
    Planter,
    PlantError,
    run_in,
)
from vcw.utils import docker_compose
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import FlagFile

_EXISTS_RC = 4
_EXISTS_MARK = "__vcw_exists__"
DEFAULT_PERM = "666"
# a regular file only: a symlink of that name is never read as the flag
_READ = (f'if [ -f "$1" ] && [ ! -L "$1" ]; then exec cat -- "$1"; '
         f'else echo {ABSENT_MARK}; exit {ABSENT_RC}; fi')
# the verifier's directory must be new (an existing one is the image's own, which the app may write legitimately),
# 0777, no sticky bit so any app user can create, replace or delete in it
_MKDIR = (f'if [ -e "$1" ] || [ -L "$1" ]; then echo {_EXISTS_MARK}; exit {_EXISTS_RC}; fi; '
          'mkdir "$1" && chmod 0777 "$1"')
# never write through an existing name (a symlink would send root's write elsewhere); noclobber (set -C)
# closes the race between the test and the write
_PLANT = (f'if [ -e "$1" ] || [ -L "$1" ]; then echo {_EXISTS_MARK}; exit {_EXISTS_RC}; fi; '
          'set -C; cat > "$1" && chmod "$2" "$1"')
# a later planter's line in a flag file this run created: only onto a regular file, never through a symlink
_APPEND = f'if [ -L "$1" ] || [ ! -f "$1" ]; then echo {_EXISTS_MARK}; exit {_EXISTS_RC}; fi; cat >> "$1"'


class FlagFilePlanter(Planter):
    """Plants one line each into a shared flag file in the verifier's directory, which the oracle creates as 0777
    without the sticky bit so the application's user can write it."""

    def __init__(self, loc: "FlagFile"):
        self.loc = loc
        self.name = f"{loc.prefix}flag{loc.suffix}"
        self.own_dir = loc.dir.rstrip("/") == VERIFIER_DIR
        self.line: Optional[str] = None  # the line this planter wrote, once it has planted one

    def _exec(self, ctx: Ctx, script: str, *args: str, stdin=None) -> docker_compose.Result:
        return run_in(ctx, self.loc.service, ["sh", "-c", script, "sh", *args], stdin=stdin)

    def _ensure_dir(self, ctx: Ctx) -> None:
        key = (self.loc.service, self.loc.dir.rstrip("/"))
        if not self.own_dir or key in ctx.state.flag_dirs:
            return
        r = self._exec(ctx, _MKDIR, key[1])
        if r.rc == _EXISTS_RC and r.out.strip() == _EXISTS_MARK:
            raise PlantError(Code.PLANT_FAILED, f"{self.loc.dir} already exists in {self.loc.service}; the flag "
                             "directory must be the verifier's own")
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"cannot create {self.loc.dir}: {r.err.strip()[-200:]}")
        ctx.state.flag_dirs.add(key)

    def plant(self, ctx: Ctx, value: str) -> None:
        self._ensure_dir(ctx)
        path = f"{self.loc.dir.rstrip('/')}/{self.name}"
        key = (self.loc.service, path)
        wrote = ctx.state.flag_files.get(key) if self.own_dir else None
        if wrote is not None and self not in wrote:  # this run's own file, no line of ours in it: one more line
            r = self._exec(ctx, _APPEND, path, stdin=f"{value}\n")
        else:
            r = self._exec(ctx, _PLANT, path, self.loc.perm or DEFAULT_PERM, stdin=f"{value}\n")
        if r.rc == _EXISTS_RC and r.out.strip() == _EXISTS_MARK:
            raise PlantError(Code.PLANT_FAILED, f"{path} already exists (a file or symlink); the flag file must "
                             "be the verifier's own")
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"plant {path}: {r.err.strip()[-200:]}")
        if self.own_dir:
            self.line = value  # read back by the other planters on this file, never by this one
            ctx.state.flag_files.setdefault(key, []).append(self)

    def _others(self, ctx: Ctx, path: str) -> set[str]:
        wrote = ctx.state.flag_files.get((self.loc.service, path), ())
        return {p.line for p in wrote if p is not self and p.line is not None}

    def check(self, ctx: Ctx) -> Observation:
        try:
            # create (category change) plants nothing: its first read creates the directory
            self._ensure_dir(ctx)
        except PlantError as e:
            return Observation("unknown", e.detail)
        path = f"{self.loc.dir.rstrip('/')}/{self.name}"
        r = self._exec(ctx, _READ, path)
        if r.rc == ABSENT_RC and r.out.strip() == ABSENT_MARK:
            return Observation("absent")
        if r.rc != 0:
            return Observation("unknown", r.err.strip()[-200:] or f"exit {r.rc}")
        others = self._others(ctx, path)
        if not others:
            return Observation("value", r.out)
        text = "".join(line for line in r.out.splitlines(keepends=True) if line.rstrip("\n") not in others)
        # only other members' lines (a shared flag file): absent for this member, not an empty value
        return Observation("value", text) if text.strip() else Observation("absent")
