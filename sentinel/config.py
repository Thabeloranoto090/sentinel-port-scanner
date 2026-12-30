"""Configuration helpers for Sentinel."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT = 0.5
DEFAULT_THREADS = 100
DEFAULT_PORTS = "1-1024"


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """Load configuration from a JSON file, falling back to defaults."""
    defaults = {
        "timeout": DEFAULT_TIMEOUT,
        "threads": DEFAULT_THREADS,
        "ports": DEFAULT_PORTS,
    }

    if path is None:
        return defaults

    config_path = Path(path)
    if not config_path.exists():
        return defaults

    with config_path.open("r", encoding="utf-8") as handle:
        loaded = json.load(handle)

    if not isinstance(loaded, dict):
        raise ValueError("Configuration file must contain a JSON object")

    merged = defaults.copy()
    merged.update({key: value for key, value in loaded.items() if value is not None})
    return merged
