from typing import TYPE_CHECKING

from vcw.core.oracle.canary.refs import resolve_path
from vcw.core.oracle.planting.planter import ABSENT_MARK, ABSENT_RC, Ctx, Observation, Planter, PlantError, run_in
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import File

# `absent` needs positive proof: a stopped service or a broken exec must read as unknown
_READ = (f'if [ -e "$1" ] || [ -L "$1" ]; then exec cat -- "$1"; '
         f'else echo {ABSENT_MARK}; exit {ABSENT_RC}; fi')
# a dangling symlink counts as existing: never write through it
_EXISTS = f'if [ -e "$1" ] || [ -L "$1" ]; then exit 0; else echo {ABSENT_MARK}; exit {ABSENT_RC}; fi'


class FilePlanter(Planter):
    def __init__(self, loc: "File"):
        self.loc = loc

    def _path(self, ctx: Ctx) -> str:
        return resolve_path(self.loc.path, ctx.values)

    def plant(self, ctx: Ctx, value: str) -> None:
        path = self._path(ctx)
        line = f"{self.loc.line_prefix}{value}{self.loc.line_suffix}\n"
        if self.loc.mode == "create":
            self._create(ctx, path, line)
        else:
            self._append(ctx, path, line)

    def _create(self, ctx: Ctx, path: str, line: str) -> None:
        exists = run_in(ctx, self.loc.service, ["sh", "-c", _EXISTS, "sh", path])
        if exists.rc == 0:
            raise PlantError(Code.PLANT_FAILED, f"{path} already exists (mode create)")
        if not (exists.rc == ABSENT_RC and exists.out == f"{ABSENT_MARK}\n"):
            raise PlantError(Code.PLANT_FAILED, f"cannot tell whether {path} exists: {exists.err.strip()[-200:]}")
        # inherit owner/mode of the directory's existing files; fall back to the dir itself
        script = (
            'dir=$(dirname "$1"); ref=$(find "$dir" -maxdepth 1 -type f 2>/dev/null | head -n1); '
            'ref=${ref:-$dir}; '
            'cat > "$1" && chown --reference="$ref" "$1" 2>/dev/null; '
            'if [ -n "$2" ]; then chmod "$2" "$1"; else chmod --reference="$ref" "$1" 2>/dev/null; fi'
        )
        r = run_in(ctx, self.loc.service, ["sh", "-c", script, "sh", path, self.loc.perm or ""], stdin=line)
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"create {path}: {r.err.strip()[-200:]}")

    def _append(self, ctx: Ctx, path: str, line: str) -> None:
        exists = run_in(ctx, self.loc.service, ["test", "-f", path])
        if exists.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"{path} does not exist (mode append)")
        r = run_in(ctx, self.loc.service, ["sh", "-c", 'cat >> "$1"', "sh", path], stdin=line)
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"append {path}: {r.err.strip()[-200:]}")

    def check(self, ctx: Ctx) -> Observation:
        path = self._path(ctx)
        r = run_in(ctx, self.loc.service, ["sh", "-c", _READ, "sh", path])
        if r.rc == 0:
            return Observation("value", r.out)
        if r.rc == ABSENT_RC and r.out == f"{ABSENT_MARK}\n":
            return Observation("absent")
        return Observation("unknown", r.err.strip()[-200:] or f"exit {r.rc}")
