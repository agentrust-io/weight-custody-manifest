"""Bound the execution of an administrator-pinned local verifier.

This is resource supervision, not a sandbox for arbitrary code. On Windows a
kill-on-close Job Object contains descendants before the first instruction. On
POSIX a new process group supports cleanup, but a child can escape that group;
callers requiring descendant containment must reject that capability profile.
No CPU-time or address-space limit is claimed on either platform.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import os
import signal
import subprocess
import threading
import time


class VerifierExecutionError(RuntimeError):
    """An execution failure is not a cryptographic proof-invalid verdict."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


@dataclass(frozen=True)
class Limits:
    timeout_seconds: float = 60.0
    stdout_bytes: int = 32768
    stderr_bytes: int = 32768
    max_parallel: int = 2
    required_capabilities: tuple[str, ...] = ()

    def __post_init__(self):
        if (type(self.timeout_seconds) not in (int, float)
                or not math.isfinite(self.timeout_seconds)
                or not 0 < self.timeout_seconds <= 600):
            raise ValueError("invalid verifier deadline")
        for value in (self.stdout_bytes, self.stderr_bytes):
            if type(value) is not int or not 1 <= value <= 1048576:
                raise ValueError("invalid verifier output bound")
        if type(self.max_parallel) is not int or not 1 <= self.max_parallel <= 32:
            raise ValueError("invalid verifier concurrency bound")
        if (not isinstance(self.required_capabilities, tuple)
                or any(not isinstance(v, str) for v in self.required_capabilities)):
            raise ValueError("invalid verifier capability requirement")


@dataclass(frozen=True)
class Completed:
    returncode: int
    stdout: bytes
    stderr: bytes


def capabilities():
    return {
        "output_bounds": True,
        "wall_deadline": True,
        "concurrency_bound": True,
        "descendant_cleanup": os.name in ("nt", "posix"),
        "descendant_containment": os.name == "nt",
        "cpu_time_limit": False,
        "address_space_limit": False,
    }


def _environment():
    # No request-provided environment, executable search path, preload hook or
    # Python module override. The executable and all arguments are explicit.
    names = ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")
    return {name: os.environ[name] for name in names if name in os.environ}


class _WindowsJob:
    """Documented Win32 APIs; assignment happens while the child is suspended."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes as w

        self.ctypes = ctypes
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k.CreateJobObjectW.argtypes = (w.LPVOID, w.LPCWSTR)
        self.k.CreateJobObjectW.restype = w.HANDLE
        self.k.SetInformationJobObject.argtypes = (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD)
        self.k.SetInformationJobObject.restype = w.BOOL
        self.k.AssignProcessToJobObject.argtypes = (w.HANDLE, w.HANDLE)
        self.k.AssignProcessToJobObject.restype = w.BOOL
        self.k.TerminateJobObject.argtypes = (w.HANDLE, w.UINT)
        self.k.TerminateJobObject.restype = w.BOOL
        self.k.QueryInformationJobObject.argtypes = (w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD, w.LPVOID)
        self.k.QueryInformationJobObject.restype = w.BOOL
        self.k.CloseHandle.argtypes = (w.HANDLE,)
        self.k.CloseHandle.restype = w.BOOL
        self.k.CreateToolhelp32Snapshot.argtypes = (w.DWORD, w.DWORD)
        self.k.CreateToolhelp32Snapshot.restype = w.HANDLE
        self.k.OpenThread.argtypes = (w.DWORD, w.BOOL, w.DWORD)
        self.k.OpenThread.restype = w.HANDLE
        self.k.ResumeThread.argtypes = (w.HANDLE,)
        self.k.ResumeThread.restype = w.DWORD

        class Basic(ctypes.Structure):
            _fields_ = [("ProcessTime", ctypes.c_longlong), ("JobTime", ctypes.c_longlong),
                        ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", w.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", w.DWORD),
                        ("SchedulingClass", w.DWORD)]

        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("Io", ctypes.c_ulonglong * 6),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        class Accounting(ctypes.Structure):
            _fields_ = [("UserTime", ctypes.c_longlong), ("KernelTime", ctypes.c_longlong),
                        ("PeriodUserTime", ctypes.c_longlong), ("PeriodKernelTime", ctypes.c_longlong),
                        ("PageFaults", w.DWORD), ("TotalProcesses", w.DWORD),
                        ("ActiveProcesses", w.DWORD), ("TerminatedProcesses", w.DWORD)]

        self.Accounting = Accounting
        self.handle = self.k.CreateJobObjectW(None, None)
        if not self.handle:
            raise VerifierExecutionError("verifier-containment-unavailable")
        limits = Extended()
        limits.Basic.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.k.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.k.CloseHandle(self.handle)
            self.handle = None
            raise VerifierExecutionError("verifier-containment-unavailable")

    def attach_and_resume(self, process):
        from ctypes import wintypes as w
        c = self.ctypes
        if not self.k.AssignProcessToJobObject(self.handle, w.HANDLE(int(process._handle))):
            raise VerifierExecutionError("verifier-containment-unavailable")

        class ThreadEntry(c.Structure):
            _fields_ = [("dwSize", w.DWORD), ("cntUsage", w.DWORD), ("threadId", w.DWORD),
                        ("ownerPid", w.DWORD), ("basePriority", w.LONG),
                        ("deltaPriority", w.LONG), ("flags", w.DWORD)]

        self.k.Thread32First.argtypes = (w.HANDLE, c.POINTER(ThreadEntry))
        self.k.Thread32First.restype = w.BOOL
        self.k.Thread32Next.argtypes = (w.HANDLE, c.POINTER(ThreadEntry))
        self.k.Thread32Next.restype = w.BOOL
        snapshot = self.k.CreateToolhelp32Snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
        if snapshot == c.c_void_p(-1).value:
            raise VerifierExecutionError("verifier-startup-failed")
        resumed = False
        try:
            entry = ThreadEntry()
            entry.dwSize = c.sizeof(entry)
            found = self.k.Thread32First(snapshot, c.byref(entry))
            while found:
                if entry.ownerPid == process.pid:
                    thread = self.k.OpenThread(0x2, False, entry.threadId)  # SUSPEND_RESUME
                    if not thread:
                        raise VerifierExecutionError("verifier-startup-failed")
                    try:
                        # CREATE_SUSPENDED produces exactly one initial suspend.
                        if self.k.ResumeThread(thread) != 1:
                            raise VerifierExecutionError("verifier-startup-failed")
                        resumed = True
                    finally:
                        self.k.CloseHandle(thread)
                    break
                found = self.k.Thread32Next(snapshot, c.byref(entry))
        finally:
            self.k.CloseHandle(snapshot)
        if not resumed:
            raise VerifierExecutionError("verifier-startup-failed")

    def close(self):
        if not self.handle:
            return
        error = False
        try:
            error = not self.k.TerminateJobObject(self.handle, 1)
            deadline = time.monotonic() + 5
            while not error:
                info = self.Accounting()
                if not self.k.QueryInformationJobObject(self.handle, 1, self.ctypes.byref(info),
                                                        self.ctypes.sizeof(info), None):
                    error = True
                    break
                if info.ActiveProcesses == 0:
                    break
                if time.monotonic() >= deadline:
                    error = True
                    break
                time.sleep(0.01)
        finally:
            self.k.CloseHandle(self.handle)
            self.handle = None
        if error:
            raise VerifierExecutionError("verifier-cleanup-failed")


class Supervisor:
    def __init__(self, limits=None):
        self.limits = limits or Limits()
        available = capabilities()
        if any(not available.get(name, False) for name in self.limits.required_capabilities):
            raise ValueError("required verifier execution capability unavailable")
        self._slots = threading.BoundedSemaphore(self.limits.max_parallel)
        self._cleanup_failed = threading.Event()

    def run(self, command, *, cwd=None):
        if self._cleanup_failed.is_set():
            raise VerifierExecutionError("verifier-supervisor-unavailable")
        if not self._slots.acquire(blocking=False):
            raise VerifierExecutionError("verifier-admission-limit")
        process, job, readers = None, None, []
        cleaned = False
        failed = threading.Event()
        output = {"stdout": bytearray(), "stderr": bytearray()}
        errors = []

        def collect(name, pipe, bound):
            try:
                while True:
                    chunk = pipe.read1(4096)
                    if not chunk:
                        return
                    remaining = bound - len(output[name])
                    output[name].extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        errors.append("verifier-" + name + "-limit")
                        failed.set()
                        return
            except (OSError, ValueError):
                errors.append("verifier-output-error")
                failed.set()

        try:
            if (not isinstance(command, (tuple, list)) or not command
                    or any(not isinstance(a, str) or "\x00" in a for a in command)
                    or not os.path.isabs(command[0])):
                raise VerifierExecutionError("verifier-startup-failed")
            deadline = time.monotonic() + self.limits.timeout_seconds
            options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE,
                       "stderr": subprocess.PIPE, "cwd": cwd, "env": _environment(),
                       "close_fds": True}
            if os.name == "nt":
                job = _WindowsJob()
                options["creationflags"] = 0x4 | subprocess.CREATE_NO_WINDOW  # suspended
            elif os.name == "posix":
                options["start_new_session"] = True
            else:
                raise VerifierExecutionError("verifier-containment-unavailable")
            process = subprocess.Popen(command, **options)
            for name, bound in (("stdout", self.limits.stdout_bytes), ("stderr", self.limits.stderr_bytes)):
                thread = threading.Thread(target=collect, args=(name, getattr(process, name), bound), daemon=True)
                thread.start()
                readers.append(thread)
            if job is not None:
                job.attach_and_resume(process)
            while process.poll() is None:
                if failed.is_set():
                    raise VerifierExecutionError(errors[0])
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise VerifierExecutionError("verifier-timeout")
                failed.wait(min(0.02, remaining))
            returncode = process.returncode
            # Kill descendants even after a normal parent exit; inherited pipes
            # must not keep reader threads or temporary inputs alive indefinitely.
            self._cleanup(process, job)
            cleaned = True
            job = None
            for thread in readers:
                thread.join(timeout=5)
            if any(thread.is_alive() for thread in readers):
                raise VerifierExecutionError("verifier-cleanup-failed")
            if failed.is_set():
                raise VerifierExecutionError(errors[0])
            if time.monotonic() > deadline:
                raise VerifierExecutionError("verifier-timeout")
            return Completed(returncode, bytes(output["stdout"]), bytes(output["stderr"]))
        except OSError:
            raise VerifierExecutionError("verifier-startup-failed") from None
        finally:
            try:
                cleanup_failed = False
                if process is not None:
                    if not cleaned:
                        try:
                            self._cleanup(process, job)
                        except (VerifierExecutionError, OSError):
                            cleanup_failed = True
                    for thread in readers:
                        thread.join(timeout=5)
                    # Never close a BufferedReader while a surviving reader owns
                    # its lock. POSIX escaped children are outside this contract.
                    for index, name in enumerate(("stdout", "stderr")):
                        if index >= len(readers) or not readers[index].is_alive():
                            getattr(process, name).close()
                    if any(thread.is_alive() for thread in readers):
                        cleanup_failed = True
                elif job is not None:
                    job.close()
                if cleanup_failed:
                    raise VerifierExecutionError("verifier-cleanup-failed")
            except (VerifierExecutionError, OSError):
                self._cleanup_failed.set()
                raise VerifierExecutionError("verifier-cleanup-failed") from None
            finally:
                self._slots.release()

    @staticmethod
    def _cleanup(process, job):
        if job is not None:
            job.close()
        elif os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            process.kill()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            raise VerifierExecutionError("verifier-cleanup-failed") from None


DEFAULT_SUPERVISOR = Supervisor()
