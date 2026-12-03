"""Local data protections for scanning and audit."""

from .redactor import RedactResult, redact_text

__all__ = ["RedactResult", "redact_text"]
