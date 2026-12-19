from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DeployRemoteTests(unittest.TestCase):
    def test_timezone_precedence_in_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            directory = Path(tmpdir)
            for name in ("ssh", "rsync"):
                stub = directory / name
                stub.write_text("#!/bin/sh\necho deploy\n" if name == "ssh" else "#!/bin/sh\nexit 1\n")
                stub.chmod(0o700)
            env_file = directory / "router.env"
            for configured, override, expected in (
                ("Asia/Tokyo", None, "Asia/Tokyo"),
                ("Asia/Tokyo", "UTC", "UTC"),
                (None, None, "UTC"),
            ):
                with self.subTest(configured=configured, override=override):
                    env_file.write_text(f"SYSLOG_TIMESTAMP_TIMEZONE={configured}\n" if configured else "")
                    command = [
                        "bash", str(ROOT / "scripts/deploy_remote.sh"), "--dry-run",
                        "--host", "test.invalid", "--target-dir", "/opt/router",
                        "--env-file", str(env_file),
                    ]
                    if override:
                        command.extend(["--syslog-timestamp-timezone", override])
                    output = subprocess.check_output(
                        command, text=True, env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}"},
                    )
                    lines = [line for line in output.splitlines() if line.startswith("SYSLOG_TIMESTAMP_TIMEZONE=")]
                    self.assertEqual(lines, [f"SYSLOG_TIMESTAMP_TIMEZONE={expected}"])
