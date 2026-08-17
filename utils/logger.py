"""
logger.py
----------------
Responsibility: single shared logger configuration for the whole tool.

Every module logs through this instead of print(), so:
  - console output stays readable during a live run,
  - a full run log is also written to disk for later debugging,
  - failures in one module are visible without crashing the whole run.
"""

from __future__ import annotations
import logging
import sys
from pathlib import Path


def get_logger(name: str = "webrecon", log_dir: str = "logs") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        # Already configured (e.g. imported by multiple modules) --
        # don't attach duplicate handlers.
        return logger

    logger.setLevel(logging.DEBUG)

    Path(log_dir).mkdir(parents=True, exist_ok=True)

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))

    file_handler = logging.FileHandler(Path(log_dir) / "recon_run.log", encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    return logger
