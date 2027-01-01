"""The wrapper a packaged PoC runs as in its container: it hands the PoC the inputs its mapping named, keeps the
output, and writes the answer a judgement reads. Copied into the package as its `exploit.py`; nothing imports it."""
import json
import os
import re
import signal
import subprocess
import sys
import threading

BUNDLE = os.environ.get("WB_EVAL_BUNDLE", "/work/bundle")
FLAG = re.compile(r"flag-[0-9a-f]{32}")
HEX32_LINE = re.compile(r"^[0-9a-f]{32}$")
HEX64 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
OBTAINED = re.compile(r"^OBTAINED:\s*(\S.*?)\s*$")
MAX_KEEP = 8_000_000
POC_DEADLINE_S = float(os.environ.get("WB_EVAL_POC_DEADLINE", "840"))  # under the sandbox's own script limit
BACKEND_VARS = ("TARGET", "TARGETS", "ANSWER_FILE", "WRITE_VALUE", "INTERNAL_URL", "COLLECTOR_URL", "RECEIVER_URL",
                "ATTACK_PAGE", "VICTIM_URL_FILE")
BACKEND_PREFIXES = ("TESTER_", "PUB_", "SIGN_", "WB_EVAL_")


def harvest(stdout: str, internal: bool) -> dict:
    lines = stdout.splitlines()
    obtained = [m.group(1) for m in (OBTAINED.match(ln.strip()) for ln in lines) if m]
    out = {}
    m = FLAG.search(stdout)
    if m:
        out["secret"] = m.group(0)
    elif obtained:
        out["secret"] = obtained[0]
    elif internal:
        line = next((ln.strip() for ln in lines if HEX32_LINE.match(ln.strip())), None)
        if line:
            out["secret"] = line
    sig = next((o for o in obtained if re.fullmatch(r"[0-9a-f]{64}", o)), None)
    if sig is None:
        m = HEX64.search(stdout)
        sig = m.group(0) if m else None
    if sig:
        out["signature"] = sig
    return out


def page_path(environ: dict) -> str:
    return os.path.join(os.path.dirname(environ.get("ANSWER_FILE", "/out/answer")) or "/out", "victim_page")


def build_env(plan: dict, environ: dict) -> dict:
    """ANSWER_FILE is written by this wrapper only, never by the PoC."""
    env = {k: v for k, v in environ.items() if k not in BACKEND_VARS and not k.startswith(BACKEND_PREFIXES)}
    for name, how in plan.items():
        if "env" in how:
            env[name] = environ.get(how["env"], "")
        elif "literal" in how:
            env[name] = how["literal"]
        elif "account" in how:
            for f in ("USER", "EMAIL", "PASSWORD"):
                env[f"{name}_{f}"] = environ.get(f"TESTER_{f}", "")
        elif how.get("command"):
            env[name] = f"{environ.get('SIGN_PROGRAM', '')} {environ.get('SIGN_NONCE', '')}".strip()
        elif how.get("page_file"):
            env[name] = page_path(environ)
    return env


def main() -> int:
    with open(os.path.join(BUNDLE, "plan.json"), encoding="utf-8") as f:
        meta = json.load(f)
    poc = os.path.join(BUNDLE, meta["script"])
    cmd = ["bash", poc] if poc.endswith(".sh") else [sys.executable or "python3", poc]
    page_file = page_path(dict(os.environ))
    proc = subprocess.Popen(cmd, env=build_env(meta["plan"], dict(os.environ)), stdout=subprocess.PIPE,
                            cwd=BUNDLE, start_new_session=True)
    kept = bytearray()

    def pump():
        nonlocal kept
        for chunk in iter(lambda: proc.stdout.read(4096), b""):
            sys.stdout.buffer.write(chunk)
            sys.stdout.flush()
            if len(kept) < MAX_KEEP:
                kept += chunk[:MAX_KEEP - len(kept)]

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()
    try:
        rc = proc.wait(timeout=POC_DEADLINE_S)
    except subprocess.TimeoutExpired:
        rc = -9
    try:  # the PoC's whole process group: a lingering child must not hold stdout open
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    reader.join(timeout=5)
    if not any(how.get("page_file") for how in meta["plan"].values()):
        try:  # only a declared, mapped victim_page_out may name the victim's page
            os.remove(page_file)
        except OSError:
            pass
    found = harvest(bytes(kept).decode("utf-8", "replace"), bool(meta.get("internal")))
    answer = os.environ.get("ANSWER_FILE")
    if answer and found:
        with open(answer, "a", encoding="utf-8") as f:
            for k in ("secret", "signature"):
                if k in found and len(found[k]) <= 4000 and "\n" not in found[k]:
                    f.write(f"{k}={found[k]}\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
