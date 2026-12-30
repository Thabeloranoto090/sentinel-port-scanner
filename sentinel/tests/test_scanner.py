"""Unit tests for sentinel components."""

from __future__ import annotations

import ipaddress
import pytest

from banners import BannerGrabber
from ports import PortServiceMapper
from scanner import ScanResult, Scanner, ProgressBar
from utils import write_csv, write_json
from config import load_config


def test_port_service_mapping() -> None:
    mapper = PortServiceMapper()
    assert mapper.get_service(80) == "HTTP"
    assert mapper.get_service(443) == "HTTPS"
    assert mapper.get_service(9999) == "unknown"


def test_port_service_mapping_rejects_invalid_port() -> None:
    mapper = PortServiceMapper()
    with pytest.raises(ValueError):
        mapper.get_service(0)
    with pytest.raises(TypeError):
        mapper.get_service("80")


def test_ip_validation() -> None:
    network = ipaddress.ip_network("192.168.1.0/24", strict=False)
    assert str(network) == "192.168.1.0/24"
    assert ipaddress.ip_address("127.0.0.1").version == 4


def test_json_export_creates_file() -> None:
    result = ScanResult(host="127.0.0.1", port=80, state="open", service="HTTP")
    output_path = write_json([result])
    assert output_path.exists()
    assert output_path.suffix == ".json"


def test_csv_export_creates_file() -> None:
    result = ScanResult(host="127.0.0.1", port=80, state="open", service="HTTP")
    output_path = write_csv([result])
    assert output_path.exists()
    assert output_path.suffix == ".csv"


def test_banner_grabbing_returns_none_for_closed_port() -> None:
    grabber = BannerGrabber(timeout=0.1)
    assert grabber.grab_banner("127.0.0.1", 1) is None


def test_scanner_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        Scanner(target="", ports="80", timeout=0.1, threads=1).run()
    with pytest.raises(ValueError):
        Scanner(target="127.0.0.1", ports="", timeout=0.1, threads=1).run()


def test_scanner_parses_port_lists() -> None:
    scanner = Scanner(target="127.0.0.1", ports="22,80-81", timeout=0.1, threads=1)
    assert scanner._parse_ports() == [22, 80, 81]


def test_scanner_builds_targets_for_subnet() -> None:
    scanner = Scanner(target="192.168.1.0/24", ports="80", timeout=0.1, threads=1, subnet=True)
    targets = scanner._build_targets()
    assert targets[0] == "192.168.1.1"
    assert len(targets) > 1


def test_load_config_merges_defaults_and_overrides(tmp_path) -> None:
    config_path = tmp_path / "sentinel.json"
    config_path.write_text('{"timeout": 0.2, "threads": 3}', encoding="utf-8")

    config = load_config(config_path)

    assert config["timeout"] == 0.2
    assert config["threads"] == 3
    assert config["ports"] == "1-1024"


def test_progress_bar_render_contains_percent() -> None:
    progress_bar = ProgressBar(total=10)
    progress_bar.advance(5)
    rendered = progress_bar.render()

    assert "50%" in rendered
    assert "[" in rendered
