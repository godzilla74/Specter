"""Lightweight debug logging for Specter. Enable with `python specter.py --debug`
(or SPECTER_DEBUG=1). Logs go to stderr where you launched the app."""
from __future__ import annotations

import logging
import os
import sys

logger = logging.getLogger("specter")


def setup(debug: bool = False) -> None:
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter("%(asctime)s [specter] %(message)s", "%H:%M:%S"))
    logger.handlers = [h]
    on = debug or os.environ.get("SPECTER_DEBUG") in ("1", "true", "yes")
    logger.setLevel(logging.DEBUG if on else logging.WARNING)
    logger.propagate = False
    if on:
        logger.debug("debug logging ON")


def d(msg, *args) -> None:
    logger.debug(msg, *args)
