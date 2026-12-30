"""Core scanning logic for Sentinel."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import List

from colorama import Fore, Style

from banners import BannerGrabber
from ports import PortServiceMapper
from utils import ensure_directories, save_log, write_csv, write_json


@dataclass
class ScanResult:
    """Represents a result for a single host-port scan."""

    host: str
    port: int
    state: str
    service: str = "unknown"
    banner: str | None = None
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, object]:
        """Convert the result to a JSON-serialisable dictionary."""
        return {
            "host": self.host,
            "port": self.port,
            "state": self.state,
            "service": self.service,
            "banner": self.banner,
            "timestamp": self.timestamp,
        }


class ProgressBar:
    """Render a simple terminal progress bar."""

    def __init__(self, total: int) -> None:
        self.total = total
        self.completed = 0

    def advance(self, count: int = 1) -> None:
        """Advance the progress bar by a given number of steps."""
        self.completed = min(self.total, self.completed + count)

    def render(self) -> str:
        """Return the current progress bar as a string."""
        if self.total <= 0:
            return "[100%]"
        ratio = self.completed / self.total
        filled = int(ratio * 10)
        bar = "#" * filled + "-" * (10 - filled)
        percent = int(ratio * 100)
        return f"[{bar}] {percent}%"


class Scanner:
    """High-level scanner that supports single hosts and subnets."""

    def __init__(self, target: str, ports: str, timeout: float, threads: int, subnet: bool = False) -> None:
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.threads = threads
        self.subnet = subnet
        self.results: List[ScanResult] = []
        self._lock = threading.Lock()
        self._banner_grabber = BannerGrabber(timeout=timeout)
        self._port_mapper = PortServiceMapper()
        self._completed_jobs = 0
        self._total_jobs = 0
        self._progress_bar: ProgressBar | None = None

    def _validate_inputs(self) -> None:
        """Validate the scanner configuration before scanning starts."""
        if not isinstance(self.target, str) or not self.target.strip():
            raise ValueError("target must be a non-empty string")
        if not isinstance(self.ports, str) or not self.ports.strip():
            raise ValueError("ports must be a non-empty string")
        if not isinstance(self.timeout, (int, float)) or self.timeout <= 0:
            raise ValueError("timeout must be a positive number")
        if not isinstance(self.threads, int) or self.threads <= 0:
            raise ValueError("threads must be a positive integer")

    def _parse_ports(self) -> List[int]:
        """Parse a comma-separated port list or range into a sorted list of ports."""
        self._validate_inputs()
        ports: List[int] = []
        for raw_entry in self.ports.split(","):
            entry = raw_entry.strip()
            if not entry:
                continue
            if "-" in entry:
                start_text, end_text = entry.split("-", 1)
                if not start_text.isdigit() or not end_text.isdigit():
                    raise ValueError(f"Invalid port range: {entry}")
                start_port, end_port = int(start_text), int(end_text)
                if start_port > end_port:
                    start_port, end_port = end_port, start_port
                ports.extend(range(start_port, end_port + 1))
            else:
                if not entry.isdigit():
                    raise ValueError(f"Invalid port entry: {entry}")
                ports.append(int(entry))
        return sorted(set(ports))

    def _build_targets(self) -> List[str]:
        """Create a list of hosts to scan from a single IP or subnet."""
        self._validate_inputs()
        try:
            ipaddress.ip_address(self.target)
            return [self.target]
        except ValueError:
            pass

        if not self.subnet:
            raise ValueError(f"Invalid target: {self.target}")

        network = ipaddress.ip_network(self.target, strict=False)
        return [str(host) for host in network.hosts()]

    def _scan_port(self, host: str, port: int) -> ScanResult:
        """Scan one host and port and return a structured result."""
        try:
            with socket.create_connection((host, port), timeout=self.timeout):
                state = "open"
        except OSError as exc:
            save_log(f"Closed {host}:{port} -> {exc}", level=20)
            return ScanResult(host=host, port=port, state="closed")

        service = self._port_mapper.get_service(port)
        banner = self._banner_grabber.grab_banner(host, port)
        return ScanResult(host=host, port=port, state="open", service=service, banner=banner)

    def run(self) -> List[ScanResult]:
        """Run the full scan across all targets and ports using a thread pool."""
        targets = self._build_targets()
        ports = self._parse_ports()
        self._total_jobs = len(targets) * len(ports)
        self._completed_jobs = 0
        self._progress_bar = ProgressBar(self._total_jobs)
        start_time = time.time()

        try:
            with ThreadPoolExecutor(max_workers=max(1, self.threads)) as executor:
                futures = {executor.submit(self._scan_port, target, port): (target, port) for target in targets for port in ports}
                for future in as_completed(futures):
                    result = future.result()
                    with self._lock:
                        self.results.append(result)
                        self._completed_jobs += 1
                    self._progress_bar.advance(1)
                    self._print_progress()
                    save_log(f"Scanned {result.host}:{result.port} -> {result.state}")
        except KeyboardInterrupt as exc:
            save_log("Scan interrupted by user", level=20)
            raise KeyboardInterrupt from exc

        elapsed = time.time() - start_time
        print()
        print(f"{Fore.GREEN}Scan completed in {elapsed:.2f}s{Style.RESET_ALL}")
        self._print_summary()
        save_log(f"Completed scan for {self.target} in {elapsed:.2f}s")
        return self.results

    def _print_progress(self) -> None:
        """Display progress to the terminal."""
        if self._progress_bar is None:
            return
        progress_text = self._progress_bar.render()
        print(f"{Fore.CYAN}Progress: {progress_text} {Style.RESET_ALL}", end="\r")

    def _print_summary(self) -> None:
        """Print a short summary of discovered services."""
        open_results = [result for result in self.results if result.state == "open"]
        summary = {
            "hosts_scanned": len(self._build_targets()),
            "ports_scanned": len(self._parse_ports()),
            "open_ports": len(open_results),
            "services": sorted({result.service for result in open_results if result.service != "unknown"}),
        }
        print(f"{Fore.YELLOW}Summary: {summary}{Style.RESET_ALL}")

    def export_results(self, results: List[ScanResult], format_name: str = "json") -> Path:
        """Export the results as JSON or CSV."""
        ensure_directories()
        if format_name == "json":
            return write_json(results)
        if format_name == "csv":
            return write_csv(results)
        raise ValueError("Unsupported format")
