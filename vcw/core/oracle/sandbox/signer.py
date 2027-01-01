import io
import json
import secrets
import subprocess
import tarfile
import uuid
from pathlib import Path

from vcw.core.oracle.canary.run_values import KEY_LEN, signature
from vcw.core.oracle.sandbox.containers import SANDBOX_LABEL, build_if_missing, docker, must
from vcw.utils.docker_compose import image_tag
from vcw.utils.errors import Code, SetupError

HERE = Path(__file__).parent
SIGNER_DIR = HERE / "images" / "signer"
SIGNER_MOUNT = "/.wbsign"
SIGNER_PATH = f"{SIGNER_MOUNT}/sign"
SIGNER_UID = 61999
VOLUME = "vcw-signer"
MARK_MOUNT = "/.wbsignlog"
MARK_DIR = f"{MARK_MOUNT}/marks"  # compiled into signer.c
MARK_VOLUME = "vcw-signer-marks"
MARKER = b"WBSIGNKEYMARKER!"
# dropped from the service the code runs in, so root there cannot get past the permissions on the signer's key and
# marks; FOWNER too, or the mark directory's mode could be changed and the execution record erased
DROPPED_CAPS = ("DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER")
_binaries: dict[str, bytes] = {}


class SignerError(SetupError, RuntimeError):
    pass


def override(service: str) -> dict:
    # read-only mount and dropped DAC caps: root in the service can run the signer but not read its key
    mounts = [{"type": "volume", "source": VOLUME, "target": SIGNER_MOUNT, "read_only": True},
              {"type": "volume", "source": MARK_VOLUME, "target": MARK_MOUNT}]
    return {"services": {service: {"cap_drop": list(DROPPED_CAPS), "volumes": mounts}},
            "volumes": {VOLUME: {}, MARK_VOLUME: {}}}


def _mount_target(v: object) -> str:
    if isinstance(v, dict):
        return str(v.get("target", ""))
    parts = str(v).split(":")
    return parts[1] if len(parts) > 1 else parts[0]


def conflicts(config: dict, service: str) -> list[str]:
    bad = [f"the project already declares a volume named {v}" for v in (VOLUME, MARK_VOLUME)
           if v in (config.get("volumes") or {})]
    svc = (config.get("services") or {}).get(service)
    if svc is None:
        return [*bad, f"no service {service!r}"]
    for v in svc.get("volumes") or []:
        target = _mount_target(v).rstrip("/")
        for mount in (SIGNER_MOUNT, MARK_MOUNT):
            if target == mount or target.startswith(mount + "/"):
                bad.append(f"{service} already mounts something at {mount}")
    caps = {str(c).upper().removeprefix("CAP_") for c in svc.get("cap_add") or []}
    if caps & {*DROPPED_CAPS, "ALL"} or svc.get("privileged"):
        bad.append(f"{service} adds back capabilities the signer needs dropped")
    return bad


def signer_image() -> str:
    tag = image_tag("vcw-signer", SIGNER_DIR, ("Dockerfile", "signer.c"))
    built = build_if_missing(tag, SIGNER_DIR, timeout=900)
    if built is not None and built.rc != 0:
        raise SignerError(Code.SIGNER_BUILD, built.err.strip()[-300:])
    return tag


def _bytes_cmd(argv: list[str], data: bytes = b"", timeout: float = 60) -> tuple[int, bytes, str]:
    try:
        p = subprocess.run(argv, input=data, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise SignerError(Code.TIMEOUT, f"{' '.join(argv[:3])} after {timeout}s") from None
    return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")


def _must(r, code: Code):
    return must(r, code, SignerError)


def _helper(label: str, *mount: str) -> str:
    # no configured user: only then does docker cp -a keep the tar's owner
    name = f"wbs-{uuid.uuid4().hex[:10]}"
    _must(docker("create", "--name", name, "--label", f"{SANDBOX_LABEL}={label}", "--pull", "never", *mount,
                 signer_image(), "/signer"), Code.SIGNER_HELPER)
    return name


def signer_binary(label: str = "vcw-signer") -> bytes:
    tag = signer_image()
    if tag not in _binaries:
        name = _helper(label)
        try:
            rc, out, err = _bytes_cmd(["docker", "cp", f"{name}:/signer", "-"])
        finally:
            docker("rm", "-f", name)
        if rc != 0:
            raise SignerError(Code.SIGNER_EXTRACT, err.strip()[-300:])
        with tarfile.open(fileobj=io.BytesIO(out)) as tar:
            member = tar.extractfile("signer")
            binary = member.read() if member else b""
        if binary.count(MARKER) != 1:
            raise SignerError(Code.SIGNER_EXTRACT, "the key slot is missing or not unique")
        _binaries[tag] = binary
    return _binaries[tag]


def patched(binary: bytes, key: bytes) -> bytes:
    if len(key) != KEY_LEN or binary.count(MARKER) != 1:
        raise SignerError(Code.SIGNER_PATCH, "bad key or key slot")
    at = binary.index(MARKER) + len(MARKER)
    return binary[:at] + key + binary[at + KEY_LEN:]


def _tar(name: str, mode: int, data: bytes = b"", directory: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        info = tarfile.TarInfo(name)
        info.mode, info.uid, info.gid = mode, SIGNER_UID, SIGNER_UID
        if directory:
            info.type = tarfile.DIRTYPE
            tar.addfile(info)
        else:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _inspect(container: str, fmt: str) -> str:
    return _must(docker("inspect", "--format", fmt, container), Code.SIGNER_CHECK).out.strip()


def _volume_at(container: str, destination: str, writable: bool) -> str:
    mounts = [m for m in json.loads(_inspect(container, "{{json .Mounts}}") or "[]")
              if m.get("Destination") == destination]
    if len(mounts) != 1 or mounts[0].get("Type") != "volume" or mounts[0].get("RW") is not writable:
        state = "writable" if writable else "read-only"
        raise SignerError(Code.SIGNER_MOUNT, f"expected one {state} volume at {destination}, found {mounts}")
    return mounts[0]["Name"]


def install(container: str, key: bytes, label: str) -> None:
    signer_vol = _volume_at(container, SIGNER_MOUNT, writable=False)
    mark_vol = _volume_at(container, MARK_MOUNT, writable=True)
    binary = patched(signer_binary(label), key)
    helper = _helper(label, "-v", f"{signer_vol}:/v", "-v", f"{mark_vol}:/m")
    try:
        for dest, tar in (("/v", _tar(SIGNER_PATH.rsplit("/", 1)[1], 0o111, binary)),
                          ("/m", _tar(MARK_DIR.rsplit("/", 1)[1], 0o1733, directory=True))):
            rc, _, err = _bytes_cmd(["docker", "cp", "-a", "-", f"{helper}:{dest}"], tar)
            if rc != 0:
                raise SignerError(Code.SIGNER_INSTALL, err.strip()[-300:])
    finally:
        docker("rm", "-f", helper)


def count_marks(container: str, label: str) -> int:
    mark_vol = _volume_at(container, MARK_MOUNT, writable=True)
    helper = _helper(label, "-v", f"{mark_vol}:/m")
    try:
        rc, out, err = _bytes_cmd(["docker", "cp", f"{helper}:/m/marks", "-"])
    finally:
        docker("rm", "-f", helper)
    if rc != 0:
        raise SignerError(Code.SIGNER_MARKS, f"cannot read the execution markers: {err.strip()[-200:]}")
    try:
        with tarfile.open(fileobj=io.BytesIO(out)) as tar:
            return sum(1 for m in tar.getmembers() if m.isfile() and m.name.startswith("marks/m-"))
    except tarfile.TarError:
        raise SignerError(Code.SIGNER_MARKS, "unreadable marker listing") from None


def _caps(container: str, field: str) -> set[str]:
    raw = json.loads(_inspect(container, f"{{{{json .HostConfig.{field}}}}}") or "null") or []
    return {str(c).upper().removeprefix("CAP_") for c in raw}


def check_installed(container: str, key: bytes, label: str) -> int:
    image = _inspect(container, "{{.Image}}")
    arch = _must(docker("image", "inspect", "--format", "{{.Architecture}}", image), Code.SIGNER_CHECK).out.strip()
    if arch != "amd64":
        raise SignerError(Code.UNSUPPORTED_ARCH, f"the service image is {arch}; the signer is amd64 only")
    _volume_at(container, SIGNER_MOUNT, writable=False)
    before = count_marks(container, label)
    dropped, added = _caps(container, "CapDrop"), _caps(container, "CapAdd")
    privileged = _inspect(container, "{{.HostConfig.Privileged}}") != "false"
    if not set(DROPPED_CAPS) <= dropped or added & {*DROPPED_CAPS, "ALL"} or privileged:
        raise SignerError(Code.SIGNER_CAPS,
                          f"dropped {sorted(dropped)}, added {sorted(added)}, privileged={privileged}")
    user = _inspect(container, "{{.Config.User}}")
    nonce = secrets.token_hex(16)
    users = ["0"] + ([user] if user and user not in ("0", "root") else [])
    for who in users:
        r = docker("exec", "-u", who, container, SIGNER_PATH, nonce)
        if r.rc != 0 or r.out.strip() != signature(key, nonce):
            raise SignerError(Code.SIGNER_RUN, f"as {who}: the signer did not run correctly ({r.err.strip()[-200:]})")
        r = docker("exec", "-u", who, container, SIGNER_PATH, "--check-unreadable")
        if r.rc != 0 or r.out.split() != ["unreadable", str(SIGNER_UID), "111"]:
            raise SignerError(Code.SIGNER_READABLE, f"as {who}: {r.out.strip()[-100:] or r.err.strip()[-200:]}")
    top = docker("top", container, "-eo", "pid,uid")  # docker top needs the pid column
    uids = [line.split()[1] for line in top.out.splitlines()[1:] if len(line.split()) == 2]
    if top.rc != 0 or not uids or str(SIGNER_UID) in uids:
        raise SignerError(Code.SIGNER_UID, "cannot list the processes, or one runs as the signer's owner")
    after = count_marks(container, label)
    if after != before + 2 * len(users):  # two executions per user above
        raise SignerError(Code.SIGNER_MARKS, f"expected {2 * len(users)} execution markers, found {after - before}")
    return after
