from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from router_diagnostics_mcp.config import AppConfig
from router_diagnostics_mcp.receiver import SyslogReceiverManager


class SyslogReceiverManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_receiver_uses_configured_bind_host(self) -> None:
        config = AppConfig(
            db_path=Path(self.temp_dir.name) / "receiver.db",
            syslog_udp_host="127.0.0.1",
            syslog_udp_port=0,
        )
        manager = SyslogReceiverManager(config, callback=lambda *_args: None)
        try:
            manager.start()
        except PermissionError:
            self.skipTest("local UDP bind is not permitted in this environment")
            return
        try:
            assert manager._udp_server is not None
            self.assertEqual(manager._udp_server.server_address[0], "127.0.0.1")
            self.assertGreater(manager._udp_server.server_address[1], 0)
        finally:
            manager.stop()


if __name__ == "__main__":
    unittest.main()
