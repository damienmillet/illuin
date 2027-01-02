import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "install.sh"
SERVICE = ROOT / "deploy" / "illuin.service"


class InstallScriptTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="illuin-installer-test-")
        self.base = Path(self.temporary.name)
        self.staging = self.base / "staging"
        self.mock_bin = self.base / "mock-bin"
        self.tmp = self.base / "tmp"
        self.staging.mkdir()
        self.mock_bin.mkdir()
        self.tmp.mkdir()
        self.log = self.base / "commands.log"
        self.logical = Path("/") / f"illuin-m1-test-{uuid.uuid4().hex}"
        self.staged_logical = self.staging / self.logical.relative_to("/")
        self._write_mocks()
        self.env = os.environ.copy()
        self.env.pop("MOCK_CURL_FAIL", None)
        self.env.update(
            {
                "PATH": f"{self.mock_bin}{os.pathsep}{self.env['PATH']}",
                "DESTDIR": str(self.staging),
                "TMPDIR": str(self.tmp),
                "INSTALL_DIR": str(self.logical / "bin"),
                "CONFIG_DIR": str(self.logical / "config"),
                "STATE_DIR": str(self.logical / "state"),
                "SERVICE_DIR": str(self.logical / "systemd"),
                "ILLUIN_VERSION": "v1.2.3",
                "MOCK_ARCH": "x86_64",
                "MOCK_USER_EXISTS": "1",
                "MOCK_LOG": str(self.log),
                "MOCK_SERVICE_SOURCE": str(SERVICE),
            }
        )

    def tearDown(self):
        self.temporary.cleanup()

    def _write_executable(self, name, content):
        path = self.mock_bin / name
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755)

    def _write_mocks(self):
        self._write_executable(
            "sudo",
            """#!/bin/sh
printf 'sudo %s\n' "$*" >> "${MOCK_LOG}"
case "${1:-}" in
    chown|setcap|systemctl|useradd) exit 0 ;;
    *) exec "$@" ;;
esac
""",
        )
        self._write_executable(
            "curl",
            """#!/bin/sh
printf 'curl %s\n' "$*" >> "${MOCK_LOG}"
if [ "${MOCK_CURL_FAIL:-}" = 1 ]; then
    exit 22
fi
output=
url=
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) output=$2; shift 2 ;;
        -w) shift 2 ;;
        -*) shift ;;
        *) url=$1; shift ;;
    esac
done
case "${url}" in
    https://github.com/damienmillet/illuin/releases/latest)
        printf '%s' 'https://github.com/damienmillet/illuin/releases/tag/v1.2.3'
        ;;
    *illuin.service) cp "${MOCK_SERVICE_SOURCE}" "${output}" ;;
    *) printf 'mock illuin binary\n' > "${output}" ;;
esac
""",
        )
        self._write_executable(
            "id",
            """#!/bin/sh
if [ "${1:-}" = -u ]; then
    printf '1000\n'
    exit 0
fi
if [ "${1:-}" = illuin ]; then
    exit "${MOCK_USER_EXISTS:-1}"
fi
exec /usr/bin/id "$@"
""",
        )
        self._write_executable(
            "uname",
            """#!/bin/sh
printf '%s\n' "${MOCK_ARCH:-x86_64}"
""",
        )

    def run_installer(self, systemd=True, updates=None):
        if systemd:
            (self.staged_logical / "systemd").mkdir(parents=True, exist_ok=True)
        env = self.env.copy()
        if updates:
            env.update(updates)
        return subprocess.run(
            ["sh", str(SCRIPT)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def command_log(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def test_installs_binary_config_env_and_versioned_systemd_unit(self):
        result = self.run_installer()
        self.assert_success(result)
        binary = self.staged_logical / "bin" / "illuin"
        config = self.staged_logical / "config" / "illuin.toml"
        env_file = self.staged_logical / "config" / "illuin.env"
        service = self.staged_logical / "systemd" / "illuin.service"
        self.assertEqual(binary.read_text(encoding="utf-8"), "mock illuin binary\n")
        self.assertNotEqual(stat.S_IMODE(binary.stat().st_mode) & 0o111, 0)
        self.assertIn(f'path = "{self.logical}/state/illuin.db"', config.read_text(encoding="utf-8"))
        values = dict(
            line.split("=", 1)
            for line in env_file.read_text(encoding="utf-8").splitlines()
        )
        self.assertEqual(
            set(values),
            {"ILLUIN_ADMIN_TOKEN", "ILLUIN_MCP_TOKEN", "ILLUIN_MCP_WRITE_TOKEN"},
        )
        for value in values.values():
            self.assertRegex(value, re.compile(r"^[0-9a-f]{64}$"))
        self.assertEqual(len(set(values.values())), 3)
        self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)
        self.assertEqual(service.read_bytes(), SERVICE.read_bytes())
        log = self.command_log()
        self.assertIn(
            "releases/v1.2.3/download/illuin-x86_64-unknown-linux-musl",
            log,
        )
        self.assertIn(
            "raw.githubusercontent.com/damienmillet/illuin/refs/tags/v1.2.3/deploy/illuin.service",
            log,
        )
        self.assertIn("systemctl daemon-reload", log)
        self.assertIn("setcap cap_net_raw+ep", log)
        self.assertIn("useradd --system", log)
        self.assertFalse(self.logical.exists())
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_repeated_install_preserves_existing_config_and_env(self):
        self.assert_success(self.run_installer())
        config = self.staged_logical / "config" / "illuin.toml"
        env_file = self.staged_logical / "config" / "illuin.env"
        config.write_text("custom config\n", encoding="utf-8")
        env_file.write_text("custom env\n", encoding="utf-8")
        env_file.chmod(0o640)
        first_log = self.command_log()
        self.assert_success(self.run_installer(updates={"MOCK_USER_EXISTS": "0"}))
        self.assertEqual(config.read_text(encoding="utf-8"), "custom config\n")
        self.assertEqual(env_file.read_text(encoding="utf-8"), "custom env\n")
        self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o640)
        second_log = self.command_log()
        self.assertEqual(first_log.count("useradd --system"), 1)
        self.assertEqual(second_log.count("useradd --system"), 1)
        self.assertFalse(self.logical.exists())

    def test_download_failure_cleans_temporary_binary(self):
        result = self.run_installer(updates={"MOCK_CURL_FAIL": "1"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(self.tmp.iterdir()), [])
        self.assertFalse((self.staged_logical / "bin" / "illuin").exists())
        self.assertFalse(self.logical.exists())

    def test_missing_systemd_directory_skips_service_without_failure(self):
        result = self.run_installer(systemd=False)
        self.assert_success(result)
        self.assertFalse((self.staged_logical / "systemd" / "illuin.service").exists())
        self.assertNotIn("systemctl daemon-reload", self.command_log())
        self.assertIn("no systemd directory was found", result.stdout)
        self.assertTrue((self.staged_logical / "bin" / "illuin").exists())
        self.assertFalse(self.logical.exists())

    def test_arm64_uses_the_aarch64_release_asset(self):
        result = self.run_installer(updates={"MOCK_ARCH": "arm64"})
        self.assert_success(result)
        self.assertIn(
            "releases/v1.2.3/download/illuin-aarch64-unknown-linux-musl",
            self.command_log(),
        )

    def test_unsupported_architecture_fails_before_download(self):
        result = self.run_installer(updates={"MOCK_ARCH": "mips"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Unsupported architecture", result.stderr)
        self.assertNotIn("curl ", self.command_log())
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_latest_resolves_one_tag_for_binary_and_service(self):
        result = self.run_installer(updates={"ILLUIN_VERSION": "latest"})
        self.assert_success(result)
        log = self.command_log()
        self.assertIn("releases/latest", log)
        self.assertIn(
            "releases/v1.2.3/download/illuin-x86_64-unknown-linux-musl",
            log,
        )
        self.assertIn(
            "raw.githubusercontent.com/damienmillet/illuin/refs/tags/v1.2.3/deploy/illuin.service",
            log,
        )
        self.assertNotIn("releases/latest/download", log)

    def test_invalid_version_is_rejected_before_download(self):
        result = self.run_installer(updates={"ILLUIN_VERSION": "v1.2.3/evil"})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Invalid Illuin version", result.stderr)
        self.assertNotIn("curl ", self.command_log())
        self.assertEqual(list(self.tmp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
