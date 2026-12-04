"""Shared helpers for optional external command-line tools (capa, FLOSS, DIE, ClamAV, Ghidra, VBoxManage).

Security rules enforced here:
- Tools are run with an argv list and ``shell=False``; file content is never passed through a shell.
- Every run has a timeout (``policy.EXTERNAL_TOOL_TIMEOUT`` by default).
- On Windows the child gets ``CREATE_NO_WINDOW`` so no console window flashes up.
- The whole process tree is contained: on Windows the tool runs in a Job Object with
  ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`` (launchers such as ``analyzeHeadless.bat`` -> java, or PyInstaller
  one-file capa/FLOSS, spawn children). On timeout the job is terminated; if the job could not be set up,
  ``taskkill /T /F /PID`` is used. Elsewhere the tool gets its own process group which is killed.
- Output goes to temporary files, not pipes, so a grandchild that inherited the handles can never block
  the caller after the tool exits or is killed.
- ``.bat``/``.cmd`` launchers are implicitly run through ``cmd.exe`` by Windows, which re-parses the
  command line. Arguments containing cmd.exe metacharacters are therefore refused for such launchers
  (BatBadBut class of argument injection).
"""

from __future__ import annotations

import contextlib
import ctypes
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import IO, Any

from cleancore.core import policy

_CMD_METACHARS = set('%^&|<>"!\r\n')
MAX_TOOL_OUTPUT = 64 * 1024 * 1024
"""stdout/stderr beyond this many bytes are discarded."""


class ToolError(RuntimeError):
    """An external tool could not be run, timed out, or exited with an unexpected status."""

    def __init__(
        self, message: str, returncode: int | None = None, stdout: str = "", stderr: str = ""
    ) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def find_tool(
    configured_path: str | None, names: Iterable[str], extra_locations: Iterable[str] = ()
) -> str | None:
    """Return an executable path: the configured path if it exists, else the first of ``names`` on PATH.

    ``configured_path`` may also be a directory containing one of ``names``. ``extra_locations`` are
    well-known absolute install paths checked last (e.g. the default VirtualBox folder).
    """
    names = list(names)
    if configured_path:
        p = Path(configured_path).expanduser()
        try:
            if p.is_file():
                return str(p)
            if p.is_dir():
                for n in names:
                    cand = p / n
                    if cand.is_file():
                        return str(cand)
        except OSError:
            pass
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    for loc in extra_locations:
        try:
            if Path(loc).is_file():
                return loc
        except OSError:
            continue
    return None


def path_arg(path: str | os.PathLike[str]) -> str:
    """Absolute path string for use as a CLI argument; never starts with '-' (no option injection)."""
    s = str(Path(path).resolve())
    if s.startswith("-"):
        raise ToolError(f"refusing suspicious path argument: {s!r}")
    return s


def _is_batch(exe: str) -> bool:
    return exe.lower().endswith((".bat", ".cmd"))


def check_batch_args(argv: Sequence[str]) -> None:
    """Raise ToolError if a .bat/.cmd launcher would receive arguments cmd.exe could reinterpret."""
    if argv and _is_batch(argv[0]):
        for a in argv[1:]:
            if _CMD_METACHARS.intersection(a):
                raise ToolError(f"argument contains characters unsafe for a batch launcher: {a!r}")


# ---------------------------------------------------------------- process-tree containment (Windows)

if sys.platform == "win32":
    from ctypes import wintypes

    class _BasicLimit(ctypes.Structure):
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
        _fields_ = [(n, ctypes.c_uint64) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimit),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _JobObjectExtendedLimitInformation = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


class _ProcessTree:
    """Owns a started tool process and everything it spawns; ``kill()`` ends the whole tree."""

    def __init__(self, proc: subprocess.Popen[bytes]) -> None:
        self.proc = proc
        self.job: int | None = None
        if sys.platform == "win32":
            self.job = self._make_job(proc)

    @staticmethod
    def _make_job(proc: subprocess.Popen[bytes]) -> int | None:
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = _ExtendedLimit()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _kernel32.SetInformationJobObject(
            job, _JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
        )
        # Assigned right after start: a child spawned in the first instant could escape the job; such
        # stragglers are still covered by the taskkill /T fallback below.
        handle = int(getattr(proc, "_handle", 0) or 0)
        if not ok or not handle or not _kernel32.AssignProcessToJobObject(job, handle):
            _kernel32.CloseHandle(job)
            return None
        return int(job)

    def kill(self) -> None:
        if self.job is not None:
            _kernel32.TerminateJobObject(self.job, 1)
        elif sys.platform == "win32":
            _taskkill_tree(self.proc.pid)
        else:
            with contextlib.suppress(OSError):
                os.killpg(self.proc.pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            self.proc.kill()

    def close(self) -> None:
        """Release the job. KILL_ON_JOB_CLOSE ends any process the tool left behind."""
        if self.job is not None:
            _kernel32.CloseHandle(self.job)
            self.job = None
        elif sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.killpg(self.proc.pid, signal.SIGKILL)


def _taskkill_tree(pid: int) -> None:
    """Fallback when no job object is available: ``taskkill /T /F /PID`` (argv list, no shell)."""
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "taskkill.exe")
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            [exe, "/T", "/F", "/PID", str(int(pid))],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
        )


def _read_output(fh: IO[bytes]) -> str:
    fh.seek(0)
    return fh.read(MAX_TOOL_OUTPUT).decode("utf-8", errors="replace")


def run_tool(
    argv: Sequence[str],
    timeout: float | None = None,
    ok_returncodes: Iterable[int] = (0,),
    cwd: str | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run an external tool safely and return the completed process (stdout/stderr decoded as UTF-8).

    The tool and every process it starts are killed on timeout. Raises ToolError on launch failure,
    timeout, or a return code not in ``ok_returncodes``.
    """
    argv = [str(a) for a in argv]
    if not argv:
        raise ToolError("empty command")
    check_batch_args(argv)
    kwargs: dict[str, object] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    else:
        kwargs["start_new_session"] = True  # own process group, killed as a whole
    to = policy.EXTERNAL_TOOL_TIMEOUT if timeout is None else timeout
    name = Path(argv[0]).name
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        try:
            proc = subprocess.Popen(  # argv list, shell=False
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=out_f,
                stderr=err_f,
                cwd=cwd,
                **kwargs,  # type: ignore[arg-type]
            )
        except OSError as exc:
            raise ToolError(f"could not start {name}: {exc}") from exc
        tree = _ProcessTree(proc)
        try:
            try:
                returncode = proc.wait(timeout=to)
            except subprocess.TimeoutExpired as exc:
                tree.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.wait(timeout=10)
                raise ToolError(f"{name} timed out after {to:g} s") from exc
            except BaseException:
                tree.kill()
                raise
        finally:
            tree.close()
        stdout = _read_output(out_f)
        stderr = _read_output(err_f)
    if returncode not in set(ok_returncodes):
        tail = (stderr or stdout or "").strip()[-500:]
        raise ToolError(
            f"{name} exited with status {returncode}: {tail}",
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )
    return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)


def extract_json_text(text: str) -> str:
    """Return the JSON object portion of tool output that may contain leading log lines."""
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object in tool output")
    return text[start : end + 1]
