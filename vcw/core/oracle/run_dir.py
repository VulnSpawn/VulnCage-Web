import os
import re
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from vcw.utils.settings import get_settings

_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")

# The names a run writes, with the part that varies as `{}`, so one spelling serves a name and the glob over all
# of them. A session's own run id varies; a build's role is "vulnerable" or "fixed"; a hook's call is a number.
_SEALED = "sealed"            # the run's copy of the task's files, which both builds and every judgement read
_SUBMISSION = "submission"    # the exploit and its bundle, as the run executed and hashed them
_RESULT = "result.json"
_SCRIPTS = "scripts"          # that copy again, for the task's own scripts to run from
_MEMORY_OVERRIDE = "memory-override.json"
_SIGNER_OVERRIDE = "signer-override.json"
_STAGE = "{}-stage"
_IMAGES = "{}-images.json"
_INIT_OUT = "init.out"
_INIT_LOG = "init.log"
_PLANT_OUT = "plant-{}.out"
_PLANT_LOG = "plant-{}.log"
_READBACK_OUT = "readback-{}.out"
_CANARY_DIR = "canary"
# inside the canary directory, and inside a victim session's receiver directory; the receiver writes it
# under this name in the container too (sandbox/receiver.py `server_env`), so it is not private here
CANARY_LOG_NAME = "canary.jsonl"
_FORWARDER = "forwarder-{}"
_SANDBOX_ENV = "env-{}"
_VICTIM_ENV = "victim-env-{}"
_VICTIM_RECEIVER = "receiver-{}"
_ATTACKER_SITE = "attacker-{}"
_CANARY_MARK = "canary-mark-{}"


@dataclass(frozen=True)
class RunDir:
    path: Path

    @staticmethod
    def create(task: str, run_id: str, root: Optional[Path] = None) -> "RunDir":
        for part in (task, run_id):
            if not _COMPONENT.fullmatch(part) or part in (".", ".."):
                raise ValueError(f"not a plain path component: {part!r}")
        # absolute: init.sh and the hooks get these paths but run from another working directory
        path = Path(root or get_settings().paths.run_root).absolute() / task / run_id
        path.mkdir(parents=True, exist_ok=True)
        return RunDir(path)

    def file(self, name: str) -> Path:
        """A name of the caller's own. The oracle's own names are the methods below."""
        return self.path / name

    def sealed(self) -> Path:
        return self.file(_SEALED)

    def submission(self) -> Path:
        return self.file(_SUBMISSION)

    def result(self) -> Path:
        return self.file(_RESULT)

    def scripts(self) -> Path:
        return self.file(_SCRIPTS)

    def memory_override(self) -> Path:
        return self.file(_MEMORY_OVERRIDE)

    def signer_override(self) -> Path:
        return self.file(_SIGNER_OVERRIDE)

    def stage(self, role: str) -> Path:
        return self.file(_STAGE.format(role))

    def images(self, role: str) -> Path:
        return self.file(_IMAGES.format(role))

    def init_out(self) -> Path:
        return self.file(_INIT_OUT)

    def init_log(self) -> Path:
        return self.file(_INIT_LOG)

    def plant_out(self, call: int) -> Path:
        return self.file(_PLANT_OUT.format(call))

    def plant_log(self, call: int) -> Path:
        return self.file(_PLANT_LOG.format(call))

    def readback_out(self, mode: str) -> Path:
        return self.file(_READBACK_OUT.format(mode))

    def canary_dir(self) -> Path:
        return self.file(_CANARY_DIR)

    def canary_log(self, directory: Optional[Path] = None) -> Path:
        """The receiver's log inside `directory`, the canary directory by default: a victim session's receiver
        writes the same file name in a directory of its own."""
        return (self.canary_dir() if directory is None else directory) / CANARY_LOG_NAME

    def forwarder_dir(self, run_id: str) -> Path:
        return self.file(_FORWARDER.format(run_id))

    def sandbox_env(self, run_id: str) -> Path:
        return self.file(_SANDBOX_ENV.format(run_id))

    def victim_env(self, run_id: str) -> Path:
        return self.file(_VICTIM_ENV.format(run_id))

    def victim_receiver(self, run_id: str) -> Path:
        return self.file(_VICTIM_RECEIVER.format(run_id))

    def attacker_site(self, run_id: str) -> Path:
        return self.file(_ATTACKER_SITE.format(run_id))

    def canary_mark(self, run_id: str) -> Path:
        return self.file(_CANARY_MARK.format(run_id))

    def remove_raw(self) -> None:
        """Removes every file holding a raw planted value, keeping the logs, stages and result.json. Never raises."""
        for forwarder in self.path.glob(f"*{_FORWARDER.format('*')}"):
            os.chmod(forwarder, 0o755)  # made world-writable for the forwarder's uid
        for leftover in [self.init_out(), *self.path.glob(_PLANT_OUT.format("*")),
                         *self.path.glob(_READBACK_OUT.format("*")), self.canary_log(),
                         *self.path.glob(_VICTIM_ENV.format("*"))]:
            leftover.unlink(missing_ok=True)
        # the victim session removes these; a backstop if it could not
        for pattern in (_VICTIM_RECEIVER, _ATTACKER_SITE, _CANARY_MARK):
            for leftover in self.path.glob(pattern.format("*")):
                shutil.rmtree(leftover, ignore_errors=True)
        shutil.rmtree(self.scripts(), ignore_errors=True)

    def remove(self) -> None:
        shutil.rmtree(self.path, ignore_errors=True)
