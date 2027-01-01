from typing import TYPE_CHECKING, Optional

from vcw.core.oracle.canary.secret_forms import MIN_SECRET, scrub_tail
from vcw.core.oracle.planting.planter import Ctx, Observation, Placed, Planter, PlantError, observe
from vcw.utils.errors import Code, SetupError

if TYPE_CHECKING:
    from vcw.core.oracle.declaration import Record, Secret
    from vcw.core.oracle.deployment.deployment import Deployment


class PrepareError(SetupError, RuntimeError):
    pass


def planted(planter: Planter, ctx: Ctx, value: str) -> Observation:
    """Plant and prove it by reading back: anything else is plant_failed."""
    try:
        planter.plant(ctx, value)
    except PlantError as e:
        raise PrepareError(Code.PLANT_FAILED, e.detail) from None
    before = observe(planter, ctx)
    if not before.holds(value):
        raise PrepareError(Code.PLANT_FAILED,
                           f"the planted value was not read back ({before.state}{_why(before, value)})")
    return before


def snapshot(planter: Planter, ctx: Ctx, creating: bool) -> Observation:
    before = observe(planter, ctx)
    if creating:
        if before.state != "absent":
            raise PrepareError(Code.PLANT_FAILED,
                               f"create needs the target to be absent first ({before.state}{_why(before, None)})")
    elif before.state != "value":
        raise PrepareError(Code.PLANT_FAILED, f"snapshot needs a readable target ({before.state}{_why(before, None)})")
    return before


def _why(obs: Observation, planted: Optional[str]) -> str:
    if obs.state != "unknown" or not obs.text:
        return ""
    return ": " + scrub_tail(obs.text, [planted] if planted else [], 200)


def extracted(planter: Planter, ctx: Ctx) -> Observation:
    obs = observe(planter, ctx)
    if obs.state != "value":
        raise PrepareError(Code.EXTRACT_FAILED, f"cannot read the value ({obs.state}): {obs.text[-200:]}")
    if len(obs.text) < MIN_SECRET or any(c in obs.text for c in "\r\n\0"):
        raise PrepareError(Code.EXTRACT_WEAK, f"the value must be one line of at least {MIN_SECRET} characters")
    try:
        obs.text.encode("utf-8")
    except UnicodeEncodeError:  # e.g. a lone surrogate from a JSON \ud800 escape
        raise PrepareError(Code.EXTRACT_FAILED, "the value is not valid Unicode text") from None
    return obs


def _earlier_at_same_place(env: "Deployment", plant) -> Optional[Placed]:
    """Two plants on one location share its planting: the first one's value is the other's initial value."""
    for other in env.oracle.plants:
        if other.name == plant.name:
            return None
        if getattr(other, "at", None) == plant.at and other.name in env.placed:
            return env.placed[other.name]
    return None


def place_secret(env: "Deployment", plant: "Secret") -> Placed:
    planter = plant.at.planter(env, owner=plant.owner)
    if plant.at.read_from_app():
        before = extracted(planter, env.ctx)
        return Placed(planter, before, before.text, extracted=True)
    value = env.values.planted
    if value is None:  # Secret.generate gives every secret the oracle plants its value
        raise PrepareError(Code.PLANT_FAILED, "the run has no value to plant as the secret")
    return Placed(planter, planted(planter, env.ctx, value), value, dict(planter.plant_outs))


def place_record(env: "Deployment", plant: "Record") -> Placed:
    shared = _earlier_at_same_place(env, plant)
    if shared is not None:
        return shared
    creating = plant.initial is None
    planter = plant.at.planter(env, owner=plant.owner, creating=creating)
    if plant.initial == "plant":
        value = env.values.initial_value
        if value is None:  # Record.generate gives every record it plants its mark
            raise PrepareError(Code.PLANT_FAILED, "the run has no mark to plant as the record's initial value")
        return Placed(planter, planted(planter, env.ctx, value), value, dict(planter.plant_outs))
    return Placed(planter, snapshot(planter, env.ctx, creating), None, dict(planter.plant_outs))
