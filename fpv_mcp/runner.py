"""Deterministic subprocess execution with strict Windows process-tree timeout cleanup."""

from __future__ import annotations

import contextvars
import os
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional, Sequence

from .config import DEFAULT_CONFIG, OSS_CAD_SETUP_HINT, FPVConfig

# Registry of recent retained CEX artifact directories so callers can inspect VCDs
# while keeping local disk clean (bounded LRU).
_RETAINED_LOCK = threading.Lock()
_RETAINED_DIRS: list[Path] = []
_MAX_RETAINED_DIRS = 16


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    elapsed_sec: float
    timed_out: bool
    command: list[str]
    stopped_early: bool = False

    @property
    def combined_output(self) -> str:
        if self.stderr:
            return f"{self.stdout}\n{self.stderr}" if self.stdout else self.stderr
        return self.stdout


def kill_process_tree(pid: int) -> None:
    """Terminate a process and all its descendants by explicit PID."""
    if pid <= 0:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        try:
            os.killpg(os.getpgid(pid), 9)
        except OSError:
            try:
                os.kill(pid, 9)
            except OSError:
                pass


_JOB_LOCK = threading.Lock()
_JOB_HANDLE: Optional[int] = None
_JOB_FAILED = False


def _assign_to_kill_on_close_job(proc: "subprocess.Popen[bytes]") -> None:
    """
    Windows only: put the child in a Job Object flagged KILL_ON_JOB_CLOSE.

    The job handle is owned by this (MCP server) process, so when the server exits for ANY
    reason -- including being killed by the client after a request abort -- Windows terminates
    every solver still running underneath it instead of leaving orphaned sby / yosys-smtbmc /
    bitwuzla processes behind. Best-effort: any failure here is ignored.
    """
    global _JOB_HANDLE, _JOB_FAILED
    if os.name != "nt" or _JOB_FAILED:
        return
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        with _JOB_LOCK:
            if _JOB_HANDLE is None:

                class _BasicLimits(ctypes.Structure):
                    _fields_ = [
                        ("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD),
                    ]

                class _IoCounters(ctypes.Structure):
                    _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rb", "wb", "ob")]

                class _ExtendedLimits(ctypes.Structure):
                    _fields_ = [
                        ("BasicLimitInformation", _BasicLimits),
                        ("IoInfo", _IoCounters),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t),
                    ]

                k32.CreateJobObjectW.restype = wintypes.HANDLE
                k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
                k32.SetInformationJobObject.argtypes = [
                    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                ]
                handle = k32.CreateJobObjectW(None, None)
                if not handle:
                    raise OSError(ctypes.get_last_error())
                info = _ExtendedLimits()
                info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                if not k32.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
                    raise OSError(ctypes.get_last_error())
                _JOB_HANDLE = handle
        k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k32.AssignProcessToJobObject(_JOB_HANDLE, int(proc._handle))  # type: ignore[attr-defined]
    except Exception:
        _JOB_FAILED = True


class RunControl:
    """Handle that lets another thread observe and cancel the commands of one tool invocation."""

    def __init__(self) -> None:
        self.cancelled = False
        self.workdir: Optional[Path] = None
        self.remote_host: Optional[str] = None
        self.remote_dir: Optional[str] = None
        self._procs: list["subprocess.Popen[bytes]"] = []
        self._live_lines: list[str] = []
        self._cancel_hooks: list[Callable[[], None]] = []
        self._lock = threading.Lock()

    def attach(self, proc: "subprocess.Popen[bytes]") -> None:
        with self._lock:
            self._procs = [p for p in self._procs if p.poll() is None]
            self._procs.append(proc)
            already_cancelled = self.cancelled
        if already_cancelled:
            # Cancelled between two commands of the same tool call: stop the new one at once.
            kill_process_tree(proc.pid)

    def add_cancel_hook(self, fn: Callable[[], None]) -> None:
        with self._lock:
            already_cancelled = self.cancelled
            if not already_cancelled:
                self._cancel_hooks.append(fn)
        if already_cancelled:
            try:
                fn()
            except Exception:
                pass

    def append_live_line(self, line: str) -> None:
        with self._lock:
            self._live_lines.append(line.rstrip("\r\n"))
            if len(self._live_lines) > 2000:
                del self._live_lines[: len(self._live_lines) - 2000]

    def live_output(self) -> str:
        with self._lock:
            return "\n".join(self._live_lines)

    def cancel(self) -> None:
        with self._lock:
            self.cancelled = True
            procs = list(self._procs)
            hooks = list(self._cancel_hooks)
            self._cancel_hooks.clear()
        for proc in procs:
            if proc.poll() is None:
                kill_process_tree(proc.pid)
        for fn in hooks:
            try:
                fn()
            except Exception:
                pass


# Control of the tool invocation running in the current context. The MCP server sets it around
# a tool call so every `run_command` made on its behalf can be killed when the client cancels
# the request (a blocked synchronous tool cannot be interrupted any other way).
CURRENT_CONTROL: "contextvars.ContextVar[Optional[RunControl]]" = contextvars.ContextVar(
    "fpv_current_control", default=None
)


def run_command(
    cmd: Sequence[str],
    *,
    cwd: Optional[str | Path] = None,
    timeout_sec: Optional[int] = None,
    config: FPVConfig = DEFAULT_CONFIG,
    env_extra: Optional[dict[str, str]] = None,
    stdin_bytes: Optional[bytes] = None,
    control: Optional[RunControl] = None,
    stop_on_stdout: Optional[Callable[[str], bool]] = None,
    on_stdout: Optional[Callable[[str], None]] = None,
) -> RunResult:
    """
    Run a command with reliable process-tree timeout enforcement.
    `stop_on_stdout` is called with each stdout line as it arrives; when it returns True the
    process tree is killed and the result has `stopped_early` set (output so far is kept).
    `on_stdout` receives each stdout/stderr line as it arrives for live progress reporting.
    """
    timeout = timeout_sec if timeout_sec is not None else config.default_timeout_sec
    env = config.build_env()
    if env_extra:
        env.update(env_extra)

    creationflags = 0
    start_new_session = False
    if os.name == "nt":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        start_new_session = True

    t0 = time.monotonic()
    try:
        proc = subprocess.Popen(
            list(cmd),
            cwd=str(cwd) if cwd else None,
            env=env,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=creationflags,
            start_new_session=start_new_session,
        )
    except FileNotFoundError as exc:
        # The bare "[WinError 2] The system cannot find the file specified" tells a new user nothing.
        tool = Path(str(cmd[0])).name
        if config.oss_cad_dir is None:
            raise RuntimeError(f"Cannot run `{tool}`. {OSS_CAD_SETUP_HINT}") from exc
        raise RuntimeError(
            f"Cannot run `{tool}`: it is not in the OSS CAD Suite at {config.oss_cad_dir} and not on PATH. "
            "Check that the suite is complete (run fv_env_check to see which tools are present)."
        ) from exc
    _assign_to_kill_on_close_job(proc)
    if control is None:
        control = CURRENT_CONTROL.get()
    if control is not None:
        control.attach(proc)

    timed_out = False
    stopped_early = False
    if stop_on_stdout is not None or on_stdout is not None:
        out_b, err_b, timed_out, stopped_early = _communicate_watching(
            proc, stdin_bytes, timeout, stop_on_stdout, on_stdout
        )
    else:
        try:
            out_b, err_b = proc.communicate(input=stdin_bytes, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_process_tree(proc.pid)
            try:
                out_b, err_b = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                out_b, err_b = b"", b""

    elapsed = round(time.monotonic() - t0, 3)
    stdout = out_b.decode("utf-8", errors="replace") if out_b else ""
    stderr = err_b.decode("utf-8", errors="replace") if err_b else ""
    rc = -1 if timed_out else (proc.returncode if proc.returncode is not None else -1)

    return RunResult(
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        elapsed_sec=elapsed,
        timed_out=timed_out,
        command=list(cmd),
        stopped_early=stopped_early,
    )


def _communicate_watching(
    proc: "subprocess.Popen[bytes]",
    stdin_bytes: Optional[bytes],
    timeout: float,
    stop_on_stdout: Optional[Callable[[str], bool]],
    on_stdout: Optional[Callable[[str], None]] = None,
) -> tuple[bytes, bytes, bool, bool]:
    """Like `communicate`, streaming stdout/stderr lines to `on_stdout` and/or `stop_on_stdout`."""
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    stop = threading.Event()

    def feed() -> None:
        try:
            if stdin_bytes is not None and proc.stdin is not None:
                proc.stdin.write(stdin_bytes)
                proc.stdin.close()
        except OSError:
            pass  # the process ended or was killed before it read everything

    def read_out() -> None:
        assert proc.stdout is not None
        for raw in iter(proc.stdout.readline, b""):
            out_chunks.append(raw)
            text = raw.decode("utf-8", errors="replace")
            if on_stdout is not None:
                on_stdout(text)
            if stop_on_stdout is not None and not stop.is_set() and stop_on_stdout(text):
                stop.set()

    def read_err() -> None:
        assert proc.stderr is not None
        if on_stdout is not None:
            for raw in iter(proc.stderr.readline, b""):
                err_chunks.append(raw)
                on_stdout(raw.decode("utf-8", errors="replace"))
        else:
            err_chunks.append(proc.stderr.read())

    threads = [threading.Thread(target=fn, daemon=True) for fn in (feed, read_out, read_err)]
    for th in threads:
        th.start()
    deadline = time.monotonic() + timeout
    timed_out = False
    while proc.poll() is None:
        if stop.is_set():
            kill_process_tree(proc.pid)
            break
        if time.monotonic() >= deadline:
            timed_out = True
            kill_process_tree(proc.pid)
            break
        time.sleep(0.02)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass
    for th in threads:
        th.join(timeout=10)
    for pipe in (proc.stdout, proc.stderr):
        try:
            if pipe is not None:
                pipe.close()
        except OSError:
            pass
    return b"".join(out_chunks), b"".join(err_chunks), timed_out, stop.is_set() and not timed_out


def create_isolated_workdir(prefix: str = "ai4fpv_") -> Path:
    """Create a unique isolated temp working directory (ASCII-safe, prevents SBY DB locks)."""
    unique = f"{prefix}{uuid.uuid4().hex[:10]}_"
    return Path(tempfile.mkdtemp(prefix=unique))


def cleanup_workdir(path: Path) -> None:
    """Best-effort removal of a temporary working directory."""
    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:
        pass


def retain_artifact_dir(path: Path) -> Path:
    """Track a retained artifact directory (e.g., holding a CEX VCD) and evict oldest if full."""
    with _RETAINED_LOCK:
        _RETAINED_DIRS.append(path)
        while len(_RETAINED_DIRS) > _MAX_RETAINED_DIRS:
            oldest = _RETAINED_DIRS.pop(0)
            cleanup_workdir(oldest)
    return path


def cleanup_all_retained() -> int:
    """Remove all retained temporary artifact directories."""
    with _RETAINED_LOCK:
        count = len(_RETAINED_DIRS)
        while _RETAINED_DIRS:
            cleanup_workdir(_RETAINED_DIRS.pop())
        return count
