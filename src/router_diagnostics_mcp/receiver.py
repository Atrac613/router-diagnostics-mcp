from __future__ import annotations

import ipaddress
import logging
import socketserver
import threading
from datetime import datetime
from typing import Callable

from .config import AppConfig
from .models import utc_now


SyslogCallback = Callable[[str, str, datetime], None]
logger = logging.getLogger(__name__)


class _ThreadingUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], callback: SyslogCallback) -> None:
        self.callback = callback
        super().__init__(server_address, _UDPHandler)


class _UDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = self.request[0]
        message = data.decode("utf-8", errors="replace").strip()
        if message:
            self.server.callback(message, self.client_address[0], utc_now())


class SyslogReceiverManager:
    def __init__(self, config: AppConfig, callback: SyslogCallback) -> None:
        self.config = config
        self.callback = callback
        self._udp_server: _ThreadingUDPServer | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        bind_host = self.config.syslog_udp_host
        self._udp_server = _ThreadingUDPServer((bind_host, self.config.syslog_udp_port), self.callback)
        udp_thread = threading.Thread(
            target=self._udp_server.serve_forever,
            name="router-syslog-udp",
            daemon=True,
        )
        udp_thread.start()
        self._threads.append(udp_thread)
        bound_host, bound_port = self._udp_server.server_address[:2]
        logger.info("UDP syslog receiver listening on %s:%s", bound_host, bound_port)
        if not _is_loopback_host(str(bound_host)):
            logger.warning(
                "UDP syslog receiver is listening on a non-loopback address. Restrict SYSLOG_UDP_HOST or firewall the port if you do not want external senders."
            )

    def stop(self) -> None:
        if self._udp_server is not None:
            self._udp_server.shutdown()
            self._udp_server.server_close()


def _is_loopback_host(host: str) -> bool:
    if host in {"0.0.0.0", "::"}:
        return False
    if host in {"localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
