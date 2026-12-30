"""Banner grabbing helpers for Sentinel."""

from __future__ import annotations

import socket
from typing import Optional


class BannerGrabber:
    """Attempt to read a service banner from a TCP endpoint."""

    def __init__(self, timeout: float = 0.5) -> None:
        self.timeout = timeout

    def grab_banner(self, host: str, port: int) -> Optional[str]:
        """Read a small banner from a service if available."""
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                return sock.recv(1024).decode("latin-1", errors="ignore").strip()
        except OSError:
            return None
