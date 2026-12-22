"""osint-edd-screener: Motor OSINT y Enhanced Due Diligence auditable y fail-closed."""

from __future__ import annotations

__version__ = "2.1.0"
RULES_VERSION = "2.1.0"
PARSER_VERSION = "2.1.0"

EXIT_OK = 0
EXIT_UNEXPECTED_ERROR = 1
EXIT_INPUT_ERROR = 2
EXIT_ALERTS_FOUND = 10
EXIT_SOURCE_DEGRADED = 20

__all__ = [
    "__version__",
    "RULES_VERSION",
    "PARSER_VERSION",
    "EXIT_OK",
    "EXIT_UNEXPECTED_ERROR",
    "EXIT_INPUT_ERROR",
    "EXIT_ALERTS_FOUND",
    "EXIT_SOURCE_DEGRADED",
]
