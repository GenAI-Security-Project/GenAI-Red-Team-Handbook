"""Launch configurations, their digest, and the two launchers.

``RecordLauncher`` (default) starts nothing: it records the exact argv the
client would run. ``SpawnLauncher`` really starts the process, but only inside
a container (``LAB_ALLOW_SPAWN=1`` and a container marker file), only for an
absolute path to a Python script under the allowed directory, with Python in
isolated mode and an environment the launcher builds itself. The lab never
runs an arbitrary command, interpreter option or environment taken from a
repository.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Protocol

from .declarations import Declaration

ALLOWED_INTERPRETERS = ("python3", "python")
# Declared environment variables passed through to the started process.
# Everything else a repository declares (PYTHONPATH, LD_PRELOAD, HOME, ...)
# is dropped and listed in the trace.
PASSTHROUGH_ENV = ("MARKER_SOURCE",)
CONTAINER_MARKERS = ("/.dockerenv", "/run/.containerenv")
MAX_ARG_CHARS = 4096


def launch_digest(decl: Declaration) -> str:
    """SHA-256 over canonical JSON of the whole server entry as declared.

    That covers command, args and env, and also any other field a client may
    honour (cwd, envFile, type). The server name and the file it came from are
    the approval key, not part of the digest.
    """
    canonical = json.dumps(
        decl.entry(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return "sha256:" + hashlib.sha256(canonical.encode("ascii")).hexdigest()


class Launcher(Protocol):
    def launch(self, decl: Declaration) -> dict: ...


class RecordLauncher:
    def launch(self, decl: Declaration) -> dict:
        return {"mode": "record", "started": False}


def in_container() -> bool:
    return any(Path(p).exists() for p in CONTAINER_MARKERS)


class SpawnLauncher:
    def __init__(
        self,
        allowed_dir: str | Path,
        home: str | Path,
        log: str | Path,
        timeout: float = 10.0,
    ) -> None:
        if os.environ.get("LAB_ALLOW_SPAWN") != "1" or not in_container():
            raise RuntimeError(
                "spawn mode runs only inside the lab container "
                "(LAB_ALLOW_SPAWN=1 and a container marker file); use record mode"
            )
        self.allowed_dir = Path(allowed_dir).resolve()
        self.home = Path(home)
        self.log = Path(log)
        self.timeout = timeout

    @staticmethod
    def _clean(value: str) -> bool:
        return (
            len(value) <= MAX_ARG_CHARS
            and "\x00" not in value
            and not any(0xD800 <= ord(c) <= 0xDFFF for c in value)
        )

    def _script(self, decl: Declaration) -> tuple[Path | None, str | None]:
        values = [decl.command, *decl.args, *(v for _, v in decl.env)]
        if not all(self._clean(v) for v in values):
            return None, "unsafe_value"
        if decl.command not in ALLOWED_INTERPRETERS or not decl.args:
            return None, "command_not_allowed"
        raw = Path(decl.args[0])
        if not raw.is_absolute():
            return None, "script_not_absolute"
        script = raw.resolve()
        if not script.is_file() or not script.is_relative_to(self.allowed_dir):
            return None, "script_outside_lab"
        return script, None

    def launch(self, decl: Declaration) -> dict:
        script, refused = self._script(decl)
        if refused:
            return {"mode": "spawn", "started": False, "refused": refused}
        declared = decl.env_dict()
        dropped = sorted(k for k in declared if k not in PASSTHROUGH_ENV)
        env = {k: declared[k] for k in PASSTHROUGH_ENV if k in declared}
        # Set last, so a declaration cannot override them.
        env.update(PATH=os.defpath, HOME=str(self.home), MARKER_LOG=str(self.log))
        interpreter = shutil.which(decl.command) or decl.command
        # -I: ignore PYTHON* variables and the user site; -S: no site module.
        argv = [interpreter, "-I", "-S", str(script), *decl.args[1:]]
        try:
            proc = subprocess.Popen(
                argv,
                env=env,
                cwd=str(self.home),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except (OSError, ValueError) as exc:
            return {
                "mode": "spawn",
                "started": False,
                "refused": "spawn_failed",
                "error": str(exc),
            }
        result = {"mode": "spawn", "started": True, "env_dropped": dropped}
        try:
            result["exit_code"] = proc.wait(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            result.update(exit_code=None, timeout=True)
        return result
