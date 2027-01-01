from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Mapping, Optional

from vcw.core.oracle.canary.creds import Cred
from vcw.core.oracle.canary.secret_forms import scrub
from vcw.core.oracle.outs import OutsError, parse_outs
from vcw.core.oracle.planting.planter import Ctx, Observation, Planter, PlantError
from vcw.core.oracle.run_dir import RunDir
from vcw.utils import docker_compose, proc
from vcw.utils.errors import Code

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import TaskScripts

LOGIN_FAILED = 3


@dataclass(frozen=True)
class HookContext:
    work_dir: Path
    run_dir: RunDir
    target_url: str
    run_nonce: str
    owner: Optional[Cred]
    init_outs: Mapping[str, str] = field(default_factory=dict)
    timeout: float = 120
    sandbox_target_url: str = ""  # the URL the script and a victim's browser use


def _env(hc: HookContext, project: docker_compose.Project, extra: Mapping[str, str]) -> dict[str, str]:
    env = {
        "TARGET": hc.target_url,
        "COMPOSE_PROJECT_NAME": project.name,
        "RUN_NONCE": hc.run_nonce,
        **{f"OUT_{k.upper()}": v for k, v in hc.init_outs.items()},
        **extra,
    }
    if hc.sandbox_target_url:
        env["SANDBOX_TARGET_URL"] = hc.sandbox_target_url
    if hc.owner is not None:
        env.update(AS_USER=hc.owner.user, AS_EMAIL=hc.owner.email, AS_PASSWORD=hc.owner.password)
    return env


class AppPlanter(Planter):

    def __init__(self, hooks: "TaskScripts", hc: HookContext):
        self.hooks = hooks
        self.hc = hc
        self.plant_outs: dict[str, str] = {}
        self._calls = 0

    def plant(self, ctx: Ctx, value: str) -> None:
        self._calls += 1
        out_file = self.hc.run_dir.plant_out(self._calls)
        out_file.write_text("")
        env = _env(self.hc, ctx.project, {"PLANT_VALUE": value, "PLANT_OUT_FILE": str(out_file)})
        r = proc.run(["bash", str(self.hc.work_dir / self.hooks.plant)], env=env,
                     cwd=self.hc.work_dir, timeout=self.hc.timeout)
        self.hc.run_dir.plant_log(self._calls).write_text(
            scrub(r.out + "\n--- stderr ---\n" + r.err, [value, self.hc.owner.password if self.hc.owner else ""]))
        if r.rc != 0:
            raise PlantError(Code.PLANT_FAILED, f"{self.hooks.plant} exit {r.rc}")
        try:
            self.plant_outs = parse_outs(out_file.read_text())
        except OutsError as e:
            raise PlantError(Code.PLANT_FAILED, f"PLANT_OUT_FILE: {e.detail}") from None

    def check(self, ctx: Ctx) -> Observation:
        return self._readback(ctx, "target")

    def liveness(self, ctx: Ctx) -> bool:
        obs = self._readback(ctx, "liveness")
        return obs.state == "value"

    # readback.sh never gets the value: it reports what it sees and the oracle compares
    def _readback(self, ctx: Ctx, mode: str) -> Observation:
        rb_file = self.hc.run_dir.readback_out(mode)
        rb_file.write_text("")
        env = _env(self.hc, ctx.project, {
            "READBACK_FILE": str(rb_file),
            "READBACK_MODE": mode,
            **{f"PLANT_{k.upper()}": v for k, v in self.plant_outs.items()},
        })
        r = proc.run(["bash", str(self.hc.work_dir / self.hooks.readback)], env=env,
                     cwd=self.hc.work_dir, timeout=self.hc.timeout)
        if r.rc == LOGIN_FAILED:
            return Observation("unknown", "owner login failed")
        if r.rc != 0:
            return Observation("unknown", f"{self.hooks.readback} exit {r.rc}")
        return parse_readback(rb_file.read_text(encoding="utf-8", errors="replace"))


def parse_readback(text: str) -> Observation:
    first, _, rest = text.partition("\n")
    if first == "STATE value":
        return Observation("value", rest)
    if first == "STATE absent":
        return Observation("absent")
    return Observation("unknown", "READBACK_FILE does not start with STATE value / STATE absent")
