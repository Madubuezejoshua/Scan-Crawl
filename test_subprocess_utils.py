import ctypes
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import subprocess_utils
from subprocess_utils import (
    OutputLimitExceeded,
    WorkspaceLimitExceeded,
    run_bounded_process,
)


class BoundedProcessTests(unittest.TestCase):
    def test_output_is_capped_and_process_is_stopped(self):
        script = (
            "import os; "
            "os.write(1, b'x' * 200000); "
            "os.write(2, b'y' * 200000)"
        )
        with self.assertRaises(OutputLimitExceeded) as raised:
            run_bounded_process(
                [sys.executable, "-c", script],
                timeout=5,
                max_output_bytes=1024,
            )

        self.assertEqual(len(raised.exception.output), 1024)

    def test_timeout_terminates_process_and_preserves_bounded_output(self):
        script = "import time; print('started', flush=True); time.sleep(10)"
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired) as raised:
            run_bounded_process(
                [sys.executable, "-c", script],
                timeout=0.8,
                max_output_bytes=1024,
            )

        self.assertLess(time.monotonic() - started, 5)
        self.assertIn(b"started", raised.exception.output)

    @unittest.skipUnless(os.name == "nt", "Windows Job Objects are platform-specific")
    def test_timeout_terminates_windows_process_tree(self):
        script = (
            "import subprocess,sys,time; "
            "child=subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
            "open(sys.argv[1], 'w').write(str(child.pid)); "
            "print(child.pid, flush=True); time.sleep(30)"
        )
        with tempfile.TemporaryDirectory() as directory:
            child_pid_path = os.path.join(directory, "child-pid")
            with self.assertRaises(subprocess.TimeoutExpired):
                run_bounded_process(
                    [sys.executable, "-c", script, child_pid_path],
                    timeout=2,
                    max_output_bytes=1024,
                )

            with open(child_pid_path, encoding="ascii") as child_pid_file:
                child_pid = int(child_pid_file.read())
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [
                ctypes.c_ulong,
                ctypes.c_int,
                ctypes.c_ulong,
            ]
            kernel32.OpenProcess.restype = ctypes.c_void_p
            kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                child_handle = kernel32.OpenProcess(0x1000, False, child_pid)
                if not child_handle and ctypes.get_last_error() == 87:
                    break
                if child_handle:
                    kernel32.CloseHandle(child_handle)
                time.sleep(0.05)
            else:
                self.fail("Timed-out subprocess left a child process running.")

    def test_nonzero_exit_code_and_output_are_returned(self):
        result = run_bounded_process(
            [sys.executable, "-c", "print('failed'); raise SystemExit(7)"],
            timeout=5,
            max_output_bytes=1024,
        )

        self.assertEqual(result.returncode, 7)
        self.assertIn("failed", result.output)

    def test_workspace_limit_terminates_process(self):
        script = (
            "import pathlib,sys,time; "
            "pathlib.Path(sys.argv[1], 'large.bin').write_bytes(b'x' * 8192); "
            "time.sleep(10)"
        )
        with tempfile.TemporaryDirectory() as workspace:
            with self.assertRaises(WorkspaceLimitExceeded) as raised:
                run_bounded_process(
                    [sys.executable, "-c", script, workspace],
                    timeout=5,
                    max_output_bytes=1024,
                    workspace_path=workspace,
                    max_workspace_bytes=1024,
                )

        self.assertGreater(raised.exception.observed, raised.exception.limit)

    def test_invalid_process_limits_are_rejected(self):
        with self.assertRaises(ValueError):
            run_bounded_process(
                [sys.executable, "-c", "pass"],
                timeout=0,
                max_output_bytes=1024,
            )

    def test_missing_executable_and_missing_workspace_fail_cleanly(self):
        with self.assertRaises(OSError):
            run_bounded_process(
                ["definitely-nonexistent-pentestee-binary-xyz"],
                timeout=5,
                max_output_bytes=1024,
            )

        with self.assertRaisesRegex(RuntimeError, "workspace limit"):
            run_bounded_process(
                [sys.executable, "-c", "import time; time.sleep(0.2)"],
                timeout=5,
                max_output_bytes=1024,
                workspace_path="nonexistent-workspace-dir-pentestee",
                max_workspace_bytes=1024,
            )

    @unittest.skipUnless(os.name == "nt", "Windows Job Objects are platform-specific")
    def test_windows_containment_does_not_require_ntresumeprocess(self):
        import subprocess_utils

        self.assertFalse(hasattr(subprocess_utils, "ntdll"))
        result = run_bounded_process(
            [sys.executable, "-c", "print('win32-documented-resume')"],
            timeout=5,
            max_output_bytes=1024,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("win32-documented-resume", result.output)

    def test_posix_cleanup_terminates_process_group_on_interruption(self):
        fake_stdout = io.BytesIO(b"")
        fake_proc = MagicMock()
        fake_proc.pid = 42424
        fake_proc.poll.side_effect = [None, None, None, -9]
        fake_proc.stdout = fake_stdout

        with patch.object(subprocess_utils.os, "name", "posix"), patch.object(
            subprocess_utils.os, "killpg", create=True
        ) as mock_killpg, patch.object(
            subprocess_utils.signal, "SIGKILL", 9, create=True
        ), patch.object(
            subprocess_utils.subprocess, "Popen", return_value=fake_proc
        ), patch.object(
            subprocess_utils.time, "sleep", side_effect=KeyboardInterrupt()
        ):
            with self.assertRaises(KeyboardInterrupt):
                run_bounded_process(
                    ["fake-bin"],
                    timeout=5,
                    max_output_bytes=1024,
                )

        mock_killpg.assert_called_with(42424, 9)


if __name__ == "__main__":
    unittest.main()
