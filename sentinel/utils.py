"""Utility helpers for the Sentinel project."""

from __future__ import annotations

import csv
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from colorama import Style, init

init(autoreset=True)

BASE_DIR = Path(__file__).resolve().parent
EXPORT_DIR = BASE_DIR / "exports"
LOG_DIR = BASE_DIR / "logs"


def ensure_directories() -> None:
    """Create export and log directories if they do not exist."""
    EXPORT_DIR.mkdir(exist_ok=True)
    LOG_DIR.mkdir(exist_ok=True)


def setup_logging() -> logging.Logger:
    """Create and configure a structured logger for the project."""
    ensure_directories()
    logger = logging.getLogger("sentinel")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.FileHandler(LOG_DIR / "sentinel.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger


def save_log(message: str, level: int = logging.INFO) -> None:
    """Append a structured informational message to the sentinel log."""
    logger = setup_logging()
    logger.log(level, message)


def colorize(message: str, color: str = "") -> str:
    """Wrap a message with ANSI colors while preserving readability."""
    return f"{color}{message}{Style.RESET_ALL}" if color else message


def _serialise_results(results: Iterable[Any]) -> list[dict[str, object]]:
    """Convert scan results into dictionaries for export."""
    serialised: list[dict[str, object]] = []
    for result in results:
        if hasattr(result, "to_dict"):
            serialised.append(result.to_dict())
        else:
            serialised.append(getattr(result, "__dict__", {}))
    return serialised


def build_export_path(extension: str) -> Path:
    """Create a timestamped export path for a file extension."""
    if extension not in {"json", "csv"}:
        raise ValueError("Unsupported export extension")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return EXPORT_DIR / f"results_{timestamp}.{extension}"


def write_json(results: Iterable[Any]) -> Path:
    """Write a list of scan results to a JSON file."""
    ensure_directories()
    path = build_export_path("json")
    with path.open("w", encoding="utf-8") as handle:
        json.dump(_serialise_results(results), handle, indent=2)
    return path


def write_csv(results: Iterable[Any]) -> Path:
    """Write scan results to a CSV file."""
    ensure_directories()
    path = build_export_path("csv")
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["host", "port", "state", "service", "banner", "timestamp"])
        writer.writeheader()
        for result in _serialise_results(results):
            writer.writerow(result)
    return path
