import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "verify_m1_acceptance",
    ROOT / "scripts" / "verify_m1_acceptance.py",
)
acceptance = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(acceptance)


class AcceptanceHelpersTest(unittest.TestCase):
    def test_catalog_covers_every_m1_category_without_duplicate_tests(self):
        expected = {
            "push_heartbeat",
            "dns_records",
            "tls_certificates",
            "detailed_timings",
            "latency_percentiles",
            "retention_aggregates",
            "maintenance_dst",
            "reminders_acknowledgement",
            "smtp",
            "telegram",
            "notification_test",
            "status_pages",
            "badges_metrics",
            "filters_charts",
            "api_tokens",
            "roles",
            "cli_check",
            "doctor",
            "mcp",
            "dashboard_palette",
            "backup_restore",
        }
        self.assertEqual(set(acceptance.REQUIRED_TESTS), expected)
        tests = [
            test
            for category_tests in acceptance.REQUIRED_TESTS.values()
            for test in category_tests
        ]
        self.assertEqual(len(tests), len(set(tests)))
        for category, category_tests in acceptance.REQUIRED_TESTS.items():
            self.assertTrue(category_tests, category)
            for test in category_tests:
                self.assertIn("::tests::", test, (category, test))

    def test_contrast_threshold_rejects_low_contrast(self):
        self.assertEqual(acceptance.contrast("#000000", "#ffffff"), 21.0)
        self.assertGreaterEqual(
            acceptance.require_contrast("#667085", "#ffffff", 4.5, "muted"),
            4.5,
        )
        with self.assertRaises(acceptance.AcceptanceError):
            acceptance.require_contrast("#ffffff", "#ffffff", 4.5, "invalid")

    def test_injected_start_failure_cleans_fixture_and_temporary_root(self):
        root = Path(tempfile.gettempdir()) / f"illuin-m1-test-{uuid.uuid4().hex}"
        fixtures = []
        original_fixture = acceptance.m0.FixtureServer

        def track_fixture(cleanup):
            fixture = original_fixture(cleanup)
            fixtures.append(fixture)
            return fixture

        args = SimpleNamespace(binary="/fake/illuin", fail_after="start")
        with (
            mock.patch.object(
                acceptance.m0,
                "verify_binary",
                return_value={"bytes": 1, "limit_bytes": 2, "description": "static-pie linked"},
            ),
            mock.patch.object(acceptance.tempfile, "mkdtemp", return_value=str(root)),
            mock.patch.object(acceptance.m0, "FixtureServer", side_effect=track_fixture),
            mock.patch("builtins.print"),
        ):
            with self.assertRaisesRegex(acceptance.AcceptanceError, "Injected failure after start"):
                acceptance.execute(args)
        self.assertFalse(root.exists())
        self.assertEqual(len(fixtures), 1)
        self.assertFalse(fixtures[0].thread.is_alive())

    def test_limitations_are_explicit(self):
        limitations = "\n".join(acceptance.LIMITATIONS)
        self.assertIn("Telegram", limitations)
        self.assertIn("screen-reader", limitations)
        self.assertIn("--external", limitations)
        self.assertIn("Uptime Kuma import is intentionally excluded", limitations)


if __name__ == "__main__":
    unittest.main()
