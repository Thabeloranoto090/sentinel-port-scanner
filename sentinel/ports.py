"""Port-to-service mapping helpers."""

from __future__ import annotations

from typing import Dict


class PortServiceMapper:
    """Map common TCP ports to service names."""

    def __init__(self) -> None:
        self._services: Dict[int, str] = {
            20: "FTP",
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            3306: "MySQL",
            5432: "PostgreSQL",
            3389: "RDP",
        }

    def get_service(self, port: int) -> str:
        """Return the name of the service for a known port.

        Args:
            port: The TCP port to look up.

        Returns:
            The mapped service name or "unknown" when no mapping exists.
        """
        if not isinstance(port, int):
            raise TypeError("port must be an integer")
        if not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        return self._services.get(port, "unknown")
