"""pii-guard-lite: remove personal data locally before text is sent to an outside AI service."""

from .detectors import DETECTORS, Finding, find_all
from .redact import Guard

__all__ = ["DETECTORS", "Finding", "Guard", "find_all"]
__version__ = "0.1.0"
