"""Subprocess runner: safe invocation with logging."""

from __future__ import annotations

import contextlib
import fcntl
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

_OLETOOLS_MODULES: dict[str, str] = {
    "olevba": "oletools.olevba",
    "oleobj": "oletools.oleobj",
    "rtfobj": "oletools.rtfobj",
}


def resolve_tool_cmd(tool: str) -> list[str]:
    """Return command prefix for a tool, falling back to ``python -m`` for oletools."""
    if shutil.which(tool):
        return [tool]
    module = _OLETOOLS_MODULES.get(tool)
    if module:
        return [sys.executable, "-m", module]
    return [tool]


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    file_not_found: bool = False
    stdout_bytes: bytes = b""
    stderr_bytes: bytes = b""


class RunLogger:
    """Append-only logger safe for use across a ProcessPoolExecutor.

    Each worker process inherits the same log path. Workers re-open the file
    in append mode on first ``log()`` call and take an inter-process
    ``fcntl.flock`` (LOCK_EX | LOCK_NB, falling back to blocking LOCK_EX) on
    every write so concurrent appends from sibling workers do not interleave
    or corrupt lines.
    """

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self._fh: TextIO | None = None
        self._lock = threading.Lock()

    def open(self) -> None:
        with self._lock:
            if self._fh is None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                self._fh = open(self.log_path, "a", encoding="utf-8")

    def log(self, message: str) -> None:
        if self._fh is None:
            self.open()
        with self._lock:
            fh = self._fh
            if fh is None:
                return
            ts = time.strftime("%Y-%m-%dT%H:%M:%S")
            line = f"[{ts}] {message}\n"
            # Inter-process lock around the write so concurrent workers
            # appending to the same file do not interleave partial lines.
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                fh.write(line)
                fh.flush()
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def close(self) -> None:
        with self._lock:
            if self._fh:
                self._fh.close()
                self._fh = None

    def __enter__(self) -> RunLogger:
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __getstate__(self) -> dict:
        state = self.__dict__.copy()
        state["_fh"] = None
        state["_lock"] = None
        return state

    def __setstate__(self, state: dict) -> None:
        self.__dict__.update(state)
        self._lock = threading.Lock()


def safe_subprocess(
    cmd: Sequence[str],
    logger: RunLogger | None = None,
    timeout: int = 300,
    cwd: str | None = None,
    env: dict | None = None,
    stdin_data: str | None = None,
    binary: bool = False,
) -> CommandResult:
    """Run a subprocess with logging and timeout handling.

    When ``binary=True`` the stdout/stderr payloads are preserved as bytes
    in ``stdout_bytes`` / ``stderr_bytes`` and the text fields are set to
    empty strings. This is required for commands whose output is itself
    binary data (e.g. ``exiftool -b -ThumbnailImage``); decoding such output
    as UTF-8 silently corrupts the bytes.
    """
    cmd_str = " ".join(cmd)
    if logger:
        logger.log(f"RUN: {cmd_str}")

    try:
        if binary:
            proc = subprocess.run(
                list(cmd),
                capture_output=True,
                text=False,
                timeout=timeout,
                cwd=cwd,
                env=env,
                input=stdin_data.encode("utf-8") if stdin_data is not None else None,
            )
            stdout_b = proc.stdout or b""
            stderr_b = proc.stderr or b""
            if logger:
                logger.log(f"RC={proc.returncode}")
                logger.log(f"STDOUT[binary]: {len(stdout_b)} bytes")
                if stderr_b:
                    logger.log(f"STDERR[binary]: {len(stderr_b)} bytes")
            return CommandResult(
                returncode=proc.returncode,
                stdout="",
                stderr="",
                stdout_bytes=stdout_b,
                stderr_bytes=stderr_b,
            )
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            env=env,
            input=stdin_data,
        )
        stdout_str = (
            proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
        )
        stderr_str = (
            proc.stderr.decode("utf-8", errors="replace") if isinstance(proc.stderr, bytes) else (proc.stderr or "")
        )
        if logger:
            logger.log(f"RC={proc.returncode}")
            if stdout_str:
                logger.log(f"STDOUT[0:2000]: {stdout_str[:2000]}")
            if stderr_str:
                logger.log(f"STDERR[0:2000]: {stderr_str[:2000]}")
        return CommandResult(returncode=proc.returncode, stdout=stdout_str, stderr=stderr_str)
    except subprocess.TimeoutExpired as e:
        if logger:
            logger.log(f"TIMEOUT after {timeout}s")
        raw_out = e.stdout
        raw_err = e.stderr
        if isinstance(raw_out, bytes):
            out_bytes = raw_out
            out_str = "" if binary else raw_out.decode("utf-8", errors="replace")
        else:
            out_str = raw_out or ""
            out_bytes = out_str.encode("utf-8", errors="replace") if binary else b""
        if isinstance(raw_err, bytes):
            err_bytes = raw_err
            err_str = "" if binary else raw_err.decode("utf-8", errors="replace")
        else:
            err_str = raw_err or ""
            err_bytes = err_str.encode("utf-8", errors="replace") if binary else b""
        return CommandResult(
            returncode=-1,
            stdout=out_str,
            stderr=err_str,
            timed_out=True,
            stdout_bytes=out_bytes,
            stderr_bytes=err_bytes,
        )
    except FileNotFoundError:
        if logger:
            logger.log(f"NOT FOUND: {cmd[0]}")
        return CommandResult(
            returncode=127,
            stdout="",
            stderr=f"{cmd[0]}: command not found",
            file_not_found=True,
        )
