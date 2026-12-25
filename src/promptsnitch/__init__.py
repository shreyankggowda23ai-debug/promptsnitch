"""PromptSnitch: local prompt-injection and secret-ask scanner."""
from .scanner import Finding, ScanReport, scan_text

__version__ = "1.0.0"
__all__ = ["Finding", "ScanReport", "scan_text", "__version__"]
