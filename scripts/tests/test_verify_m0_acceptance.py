import importlib.util
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "verify_m0_acceptance",
    ROOT / "scripts" / "verify_m0_acceptance.py",
)
acceptance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(acceptance)


class AcceptanceHelpersTest(unittest.TestCase):
    def test_configured_uuid_controls_initial_stagger(self):
        for stagger in (0, 1, 999):
            with self.subTest(stagger=stagger):
                value = acceptance.configured_uuid(7, stagger)
                self.assertEqual(value.int % 1000, stagger)
                self.assertEqual(str(uuid.UUID(str(value))), str(value))

    def test_failure_cleanup_kills_process_fixture_and_removes_root(self):
        root = Path(tempfile.mkdtemp(prefix="illuin-m0-cleanup-test-"))
        cleanup = acceptance.Cleanup(root)
        try:
            fixture = acceptance.FixtureServer(cleanup)
            managed = cleanup.spawn(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                cwd=root,
                env=os.environ.copy(),
                label="cleanup-test",
            )
            self.assertIsNone(managed.poll())
            self.assertEqual(acceptance.http_status(fixture.port, "/ok"), 200)
            with self.assertRaises(acceptance.AcceptanceError):
                try:
                    raise acceptance.AcceptanceError("Injected test failure")
                except BaseException:
                    cleanup.print_logs()
                    cleanup.clean()
                    cleanup.verify()
                    raise
            self.assertEqual(managed.poll(), -signal.SIGKILL)
            self.assertFalse(fixture.thread.is_alive())
            self.assertFalse(root.exists())
            cleanup.clean()
        finally:
            cleanup.clean()


if __name__ == "__main__":
    unittest.main()
