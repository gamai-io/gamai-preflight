"""Preflight: one gate that asks guard (text) and tripwire (log) together."""
from .core import PreflightError, check, combine, scan_log, scan_text  # noqa: F401

__version__ = "0.1.0"
__all__ = ["scan_text", "scan_log", "check", "combine", "PreflightError", "__version__"]
