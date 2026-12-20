"""The language of texts for the user. The plugin's own setting `language` (auto, en, ru) comes first;
with auto, Russian when Hermes shows Russian (display.language), English otherwise.

Messages for the agent stay in English: they are read by the model, not by the user.
"""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)


def _ru(value: object) -> bool:
    return isinstance(value, str) and value.lower().replace("_", "-").split("-")[0] == "ru"


def chosen() -> str:
    """The plugin's setting: auto, en or ru."""
    try:
        from hermes_cli.config import load_config_readonly  # cached by Hermes on the file's signature
        entry = (((load_config_readonly().get("plugins") or {}).get("entries") or {}).get("srtbox") or {})
        value = (entry.get("settings") or {}).get("language")
    except Exception:
        return "auto"
    return value if value in ("en", "ru") else "auto"


def current() -> str:
    if (value := chosen()) != "auto":
        return value
    try:
        from hermes_cli.config import load_config_readonly
        return "ru" if _ru((load_config_readonly().get("display") or {}).get("language")) else "en"
    except Exception:
        logger.debug("srtbox: the display language is unknown", exc_info=True)
        return "en"


def T(ru: str, en: str) -> str:
    return ru if current() == "ru" else en
