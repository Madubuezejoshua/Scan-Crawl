import ctypes
import os
import signal
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import List, Optional, Sequence

WINDOWS_CREATE_SUSPENDED = 0x00000004
WINDOWS_TH32CS_SNAPTHREAD = 0x00000004
WINDOWS_THREAD_SUSPEND_RESUME = 0x0002
WINDOWS_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
WINDOWS_JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS = 9


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    output: str


class OutputLimitExceeded(RuntimeError):
    def __init__(self, command: Sequence[str], limit: int, output: bytes) -> None:
        self.command = tuple(command)
        self.limit = limit
        self.output = output
        super().__init__(f"Subprocess output exceeded the {limit}-byte limit.")


class WorkspaceLimitExceeded(RuntimeError):
    def __init__(self, limit: int, observed: int) -> None:
        self.limit = limit
        self.observed = observed
        super().__init__(
            f"Subprocess workspace exceeded the {limit}-byte limit "
            f"(observed {observed} bytes)."
        )


def _directory_size(path: str) -> int:
    total = 0

    def raise_walk_error(error: OSError) -> None:
        raise error

    for root, _, filenames in os.walk(
        path,
        followlinks=False,
        onerror=raise_walk_error,
    ):
        for filename in filenames:
            file_path = os.path.join(root, filename)
            try:
                file_info = os.stat(file_path, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(file_info.st_mode):
                total += file_info.st_size
    return total


def _create_windows_job_object():
    from ctypes import wintypes

    class BasicLimitInformation(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class ExtendedLimitInformation(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimitInformation),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class ThreadEntry32(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [
        wintypes.HANDLE,
        wintypes.HANDLE,
    ]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    kernel32.Thread32First.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry32)]
    kernel32.Thread32First.restype = wintypes.BOOL
    kernel32.Thread32Next.argtypes = [wintypes.HANDLE, ctypes.POINTER(ThreadEntry32)]
    kernel32.Thread32Next.restype = wintypes.BOOL
    kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenThread.restype = wintypes.HANDLE
    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    job_handle = kernel32.CreateJobObjectW(None, None)
    if not job_handle:
        raise ctypes.WinError(ctypes.get_last_error())
    information = ExtendedLimitInformation()
    information.BasicLimitInformation.LimitFlags = WINDOWS_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(
        job_handle,
        WINDOWS_JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
        ctypes.byref(information),
        ctypes.sizeof(information),
    ):
        error = ctypes.WinError(ctypes.get_last_error())
        kernel32.CloseHandle(job_handle)
        raise error
    return job_handle, kernel32, ThreadEntry32


def _resume_suspended_process_threads(pid: int, kernel32, thread_entry_cls) -> None:
    from ctypes import wintypes

    invalid_handle = wintypes.HANDLE(-1).value
    snapshot = kernel32.CreateToolhelp32Snapshot(WINDOWS_TH32CS_SNAPTHREAD, 0)
    if not snapshot or snapshot == invalid_handle:
        raise ctypes.WinError(ctypes.get_last_error())

    resumed_count = 0
    try:
        entry = thread_entry_cls()
        entry.dwSize = ctypes.sizeof(thread_entry_cls)
        if not kernel32.Thread32First(snapshot, ctypes.byref(entry)):
            error_code = ctypes.get_last_error()
            if error_code:
                raise ctypes.WinError(error_code)
            raise OSError("Could not enumerate threads of suspended subprocess.")

        while True:
            if entry.th32OwnerProcessID == pid:
                thread_handle = kernel32.OpenThread(
                    WINDOWS_THREAD_SUSPEND_RESUME,
                    False,
                    entry.th32ThreadID,
                )
                if not thread_handle:
                    raise ctypes.WinError(ctypes.get_last_error())
                try:
                    previous_count = kernel32.ResumeThread(thread_handle)
                    if previous_count == 0xFFFFFFFF:
                        raise ctypes.WinError(ctypes.get_last_error())
                    resumed_count += 1
                finally:
                    kernel32.CloseHandle(thread_handle)
            if not kernel32.Thread32Next(snapshot, ctypes.byref(entry)):
                break
    finally:
        kernel32.CloseHandle(snapshot)

    if resumed_count == 0:
        raise OSError("Could not locate any thread in suspended subprocess to resume.")


def _assign_process_to_windows_job(process, job_handle, kernel32, thread_entry_cls) -> None:
    from ctypes import wintypes

    process_handle = wintypes.HANDLE(int(getattr(process, "_handle")))
    if not kernel32.AssignProcessToJobObject(job_handle, process_handle):
        raise ctypes.WinError(ctypes.get_last_error())
    _resume_suspended_process_threads(process.pid, kernel32, thread_entry_cls)


def run_bounded_process(
    command: Sequence[str],
    *,
    timeout: float,
    max_output_bytes: int,
    workspace_path: Optional[str] = None,
    max_workspace_bytes: Optional[int] = None,
) -> ProcessResult:
    if not command or any(not isinstance(argument, str) for argument in command):
        raise ValueError("Subprocess command must be a non-empty sequence of strings.")
    if timeout <= 0 or max_output_bytes <= 0:
        raise ValueError("Subprocess timeout and output limit must be positive.")
    if (workspace_path is None) != (max_workspace_bytes is None):
        raise ValueError("Workspace path and size limit must be provided together.")
    if max_workspace_bytes is not None and max_workspace_bytes <= 0:
        raise ValueError("Workspace size limit must be positive.")

    windows_job_handle = None
    windows_kernel32 = None
    windows_thread_entry_cls = None
    creationflags = 0
    if os.name == "nt":
        windows_job_handle, windows_kernel32, windows_thread_entry_cls = (
            _create_windows_job_object()
        )
        creationflags = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_SUSPENDED", WINDOWS_CREATE_SUSPENDED)
        )
    try:
        process = subprocess.Popen(
            list(command),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            shell=False,
            bufsize=0,
            creationflags=creationflags,
            start_new_session=os.name == "posix",
        )
    except Exception:
        if windows_job_handle is not None:
            windows_kernel32.CloseHandle(windows_job_handle)
        raise
    if windows_job_handle is not None:
        try:
            _assign_process_to_windows_job(
                process,
                windows_job_handle,
                windows_kernel32,
                windows_thread_entry_cls,
            )
        except Exception as error:
            process.kill()
            process.wait()
            if process.stdout is not None:
                process.stdout.close()
            windows_kernel32.CloseHandle(windows_job_handle)
            raise RuntimeError(
                f"Could not contain subprocess in a Windows job object: {error}"
            ) from error
    captured = bytearray()
    output_exceeded = threading.Event()
    reader_errors: List[Exception] = []
    job_handle_lock = threading.Lock()
    posix_pgrp_killed = False
    posix_kill_lock = threading.Lock()

    def terminate_posix_group() -> None:
        nonlocal posix_pgrp_killed
        if os.name != "posix":
            return
        kill_process_group = getattr(os, "killpg", None)
        if kill_process_group is None:
            return
        with posix_kill_lock:
            if posix_pgrp_killed:
                return
            posix_pgrp_killed = True
        try:
            kill_sig = getattr(signal, "SIGKILL", signal.SIGTERM)
            kill_process_group(process.pid, kill_sig)
        except OSError:
            pass

    def terminate_process() -> None:
        nonlocal windows_job_handle
        if windows_job_handle is not None:
            with job_handle_lock:
                if windows_job_handle is not None:
                    windows_kernel32.CloseHandle(windows_job_handle)
                    windows_job_handle = None
            return
        if os.name == "posix":
            terminate_posix_group()
            if process.poll() is None:
                try:
                    process.kill()
                except OSError:
                    pass
            return
        if process.poll() is not None:
            return
        try:
            process.kill()
        except OSError:
            pass

    def drain_output() -> None:
        try:
            while True:
                chunk = process.stdout.read(65536)
                if not chunk:
                    return
                remaining = max_output_bytes - len(captured)
                if remaining > 0:
                    captured.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    output_exceeded.set()
                    terminate_process()
                    return
        except (OSError, ValueError) as error:
            reader_errors.append(error)
            terminate_process()

    reader = threading.Thread(target=drain_output, name="scanner-subprocess-output", daemon=True)
    reader.start()
    timed_out = False
    workspace_exceeded = False
    workspace_size = 0
    workspace_error = None
    deadline = time.monotonic() + timeout
    try:
        while process.poll() is None:
            if workspace_path is not None:
                try:
                    workspace_size = _directory_size(workspace_path)
                except OSError as error:
                    workspace_error = error
                    terminate_process()
                    break
                if workspace_size > max_workspace_bytes:
                    workspace_exceeded = True
                    terminate_process()
                    break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                terminate_process()
                break
            time.sleep(min(0.02, remaining))
        process.wait()
    finally:
        if process.poll() is None:
            terminate_process()
        # Always tear down the POSIX process group even if the direct child already exited,
        # matching Windows KILL_ON_JOB_CLOSE semantics and preventing orphaned grandchildren
        # from holding stdout open or surviving after run_bounded_process() returns.
        terminate_posix_group()
        if windows_job_handle is not None:
            with job_handle_lock:
                if windows_job_handle is not None:
                    windows_kernel32.CloseHandle(windows_job_handle)
                    windows_job_handle = None
        try:
            if process.poll() is None:
                try:
                    process.wait(timeout=5)
                except (OSError, subprocess.SubprocessError):
                    pass
            reader.join(timeout=5)
            if reader.is_alive():
                if process.stdout is not None:
                    process.stdout.close()
                reader.join(timeout=1)
        finally:
            if process.stdout is not None:
                try:
                    process.stdout.close()
                except OSError:
                    pass

    output = bytes(captured)
    if timed_out:
        raise subprocess.TimeoutExpired(
            list(command),
            timeout,
            output=output,
        )
    if workspace_error is not None:
        raise RuntimeError(
            f"Could not enforce the subprocess workspace limit: {workspace_error}"
        ) from workspace_error
    if workspace_exceeded:
        raise WorkspaceLimitExceeded(max_workspace_bytes, workspace_size)
    if output_exceeded.is_set():
        raise OutputLimitExceeded(command, max_output_bytes, output)
    if reader_errors:
        raise RuntimeError(f"Failed while reading subprocess output: {reader_errors[0]}")

    return ProcessResult(
        returncode=process.returncode,
        output=output.decode("utf-8", errors="replace"),
    )
