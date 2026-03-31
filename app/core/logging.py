"""Logging configuration utilities for the application."""

import logging
from logging.config import dictConfig


def setup_logging(log_level: str = "INFO") -> None:
    """Configure application-wide logging using a dict-based config."""

    dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "standard": {
                    "format": "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
                }
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
                    "formatter": "standard",
                    "level": log_level.upper(),
                }
            },
            "root": {
                "handlers": ["console"],
                "level": log_level.upper(),
            },
        }
    )

    logging.getLogger(__name__).info("Logging initialized", extra={"level": log_level.upper()})
