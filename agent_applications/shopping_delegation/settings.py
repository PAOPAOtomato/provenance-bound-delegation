"""Location and loading of the shopping-delegation configuration."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from nlip_sdk.config import load_config

APP_DIR = Path(__file__).resolve().parent
CONFIG_PATH = APP_DIR / "config.toml"
# Overrides the config file's `defense`, e.g. for an evaluation run.
DEFENSE_ENV = "SHOPPING_DEFENSE"


def load_settings(path: str | Path = CONFIG_PATH, defense: str | None = None) -> dict[str, Any]:
    config = load_config(path)
    apply_defense(config, defense or os.getenv(DEFENSE_ENV) or config.get("defense", "none"))
    return config


def apply_defense(config: dict[str, Any], name: str) -> None:
    """Enable the security extensions of one [defenses.<name>] profile on every entity."""
    defenses = config.get("defenses", {})
    if name not in defenses:
        choices = ", ".join(defenses) or "none defined"
        raise ValueError(f"Unknown defense {name!r}. Choose from: {choices}.")
    for entity, settings in config["entities"].items():
        settings["security"] = dict(defenses[name].get(entity, {}))
    config["defense"] = name


def resolve_path(path: str | Path) -> Path:
    """Resolve a configured path relative to the application directory."""
    path = Path(path)
    return path if path.is_absolute() else APP_DIR / path
