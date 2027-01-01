import os
from pathlib import Path
from typing import Iterable

from vcw.utils.errors import Code, CodedError

DANGEROUS_CAPS = frozenset({"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT", "NET_ADMIN",
                            "DAC_READ_SEARCH", "MAC_ADMIN", "MAC_OVERRIDE", "BPF", "PERFMON", "SYS_TIME"})
HOST_NAMESPACES = ("pid", "ipc", "uts", "userns_mode", "cgroup")


class PolicyError(CodedError, ValueError):
    def __init__(self, violations: Iterable[str]):
        self.violations = tuple(violations)
        super().__init__(Code.COMPOSE_POLICY, "; ".join(self.violations))


def _inside(path: str, root: Path) -> bool:
    if "$" in path or "://" in path:
        return False
    real = os.path.realpath(path)
    base = os.path.realpath(root)
    return real == base or real.startswith(base + os.sep)


def _service(name: str, svc: dict, raw: dict, stage: Path) -> list[str]:
    bad = []
    if svc.get("privileged"):
        bad.append(f"{name}: privileged")
    mode = str(svc.get("network_mode") or "")
    if mode == "host" or mode.startswith("container:"):
        bad.append(f"{name}: network_mode {mode}")
    for ns in HOST_NAMESPACES:  # the host's, or a container outside the project
        value = str(svc.get(ns) or "")
        if value == "host" or value.startswith("container:"):
            bad.append(f"{name}: {ns} {value}")
    if svc.get("device_cgroup_rules"):
        bad.append(f"{name}: device_cgroup_rules")
    bad += [f"{name}: volumes_from {v}" for v in svc.get("volumes_from") or [] if str(v).startswith("container:")]
    caps = {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_add") or []}
    if caps & DANGEROUS_CAPS:
        bad.append(f"{name}: cap_add {sorted(caps & DANGEROUS_CAPS)}")
    if svc.get("devices"):
        bad.append(f"{name}: devices")
    for opt in svc.get("security_opt") or []:
        o = str(opt).replace("=", ":")
        if "unconfined" in o or o == "label:disable":
            bad.append(f"{name}: security_opt {opt}")
    for v in svc.get("volumes") or []:
        if v.get("type") == "bind" and not _inside(str(v.get("source", "")), stage):
            bad.append(f"{name}: bind mount from outside the project ({v.get('source')})")
    build = svc.get("build")
    if build is not None:
        contexts = [build.get("context", "")] + list((build.get("additional_contexts") or {}).values())
        bad += [f"{name}: build context outside the project ({c})" for c in contexts if not _inside(str(c), stage)]
        if build.get("network") == "host":
            bad.append(f"{name}: build network host")
        if build.get("ssh"):
            bad.append(f"{name}: build ssh")
    for env_file in raw.get("env_file") or []:
        path = env_file.get("path") if isinstance(env_file, dict) else env_file
        if not _inside(str(path), stage):
            bad.append(f"{name}: env_file outside the project ({path})")
    return bad


# every host path must stay in the stage dir, or a compose file could mount the docker socket or the run dir
def check_policy(config: dict, raw_config: dict, stage: Path) -> None:
    bad: list[str] = []
    raw_services = raw_config.get("services", {})
    for name, svc in sorted(config.get("services", {}).items()):
        bad += _service(name, svc, raw_services.get(name, {}), stage)
    for kind in ("volumes", "networks"):
        for item_name, item in sorted((config.get(kind) or {}).items()):
            if (item or {}).get("external"):
                bad.append(f"{kind} {item_name}: external")
    for vname, vol in sorted((config.get("volumes") or {}).items()):
        vol = vol or {}
        if vol.get("driver") not in (None, "local"):
            bad.append(f"volume {vname}: driver {vol.get('driver')}")
        device = (vol.get("driver_opts") or {}).get("device")
        if device is not None and not _inside(str(device), stage):
            bad.append(f"volume {vname}: device outside the project ({device})")
    for kind in ("secrets", "configs"):
        for sname, item in sorted((config.get(kind) or {}).items()):
            path = (item or {}).get("file")
            if path is not None and not _inside(str(path), stage):
                bad.append(f"{kind} {sname}: file outside the project ({path})")
    if bad:
        raise PolicyError(bad)
