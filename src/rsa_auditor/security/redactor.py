"""Deterministic redaction for source and untrusted text crossing a data boundary."""

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RedactResult:
    text: str
    redacted_count: int


_PEM_BEGIN = r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
_PEM_END = r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
_PEM = re.compile(rf"{_PEM_BEGIN}[\s\S]*?(?:{_PEM_END}|\Z)", re.IGNORECASE)
_PEM_END_ONLY = re.compile(rf"\A[\s\S]*?{_PEM_END}", re.IGNORECASE)
_KEY = (
    r"(?:[a-z][a-z0-9]*[-_])*"
    r"(?:api[-_]?key|access[-_]?key|secret[-_]?key|private[-_]?key|"
    r"client[-_]?secret|secret|password|passwd|token|dsn|connection[-_]?string)"
)
_ASSIGNMENT = re.compile(
    rf"(?P<prefix>(?<![\w-])(?:{_KEY}|authorization)[\"']?[ \t]*(?:[:=])[ \t]*)"
    r"""(?!["']?\[REDACTED_[A-Z_]+\])"""
    r"""(?P<value>\"\"\"[\s\S]*?(?:\"\"\"|\Z)|'''[\s\S]*?(?:'''|\Z)|"""
    r""""(?:\\[^\r\n]|[^"\\\r\n])*(?:"|(?=\r?$))|"""
    r"""'(?:\\[^\r\n]|[^'\\\r\n])*(?:'|(?=\r?$))|"""
    r"""\x60[^\x60]*?(?:\x60|\Z)|"""
    r"""(?:>|[|])[+-]?[0-9]?[ \t]*\r?\n(?:[ \t]+[^\r\n]*(?:\r?\n|$))+|"""
    r"""bearer[ \t]+[A-Za-z0-9._~+/=-]+|[^\s'",;}\]]+)""",
    re.IGNORECASE | re.MULTILINE,
)
_CREDENTIAL_URL = re.compile(
    r"(?P<scheme>\b[a-z][a-z0-9+.-]*://)"
    r"[^/\s@\"'<>]+:[^/\s@\"'<>]+(?=@)",
    re.IGNORECASE,
)
_TOKEN = re.compile(
    r"(?<![\w-])(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|"
    r"github_pat_[A-Za-z0-9_]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16})(?![\w-])"
    r"|\b(?i:bearer)[ \t]+[A-Za-z0-9._~+/=-]{6,}"
)
_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0[xX])?[A-Fa-f0-9]{64,}(?![0-9A-Za-z])")
_BASE64_LINE = re.compile(r"(?m)^[ \t]*[A-Za-z0-9+/]{64,}={0,2}[ \t]*(?=\r?$)")


def _hide_assignment(match: re.Match[str]) -> str:
    value = match["value"].strip().strip("\"'\x60")
    marker = "[REDACTED_HEX_KEY]" if _HEX.fullmatch(value) else "[REDACTED_SECRET]"
    # A block scalar match can end on a newline; preserve its boundary.
    newline = "\r\n" if match["value"].endswith("\r\n") else "\n" if match["value"].endswith("\n") else ""
    return match["prefix"] + marker + newline


def _hide_credentials(match: re.Match[str]) -> str:
    return match["scheme"] + "[REDACTED_CREDENTIALS]"


def redact_text(text: str, *, preserve_lines: bool = False) -> RedactResult:
    """Redact recognized secrets and optionally retain source line numbering."""
    count = 0
    for pattern, placeholder in (
        (_PEM, "[REDACTED_PRIVATE_KEY_BLOCK]"),
        (_PEM_END_ONLY, "[REDACTED_PRIVATE_KEY_BLOCK]"),
        (_ASSIGNMENT, _hide_assignment),
        (_CREDENTIAL_URL, _hide_credentials),
        (_TOKEN, "[REDACTED_SECRET]"),
        (_HEX, "[REDACTED_HEX_KEY]"),
        (_BASE64_LINE, "[REDACTED_SECRET]"),
    ):
        if preserve_lines:
            def replacement(match: re.Match[str]) -> str:
                result = placeholder(match) if callable(placeholder) else placeholder
                missing = match[0].count("\n") - result.count("\n")
                return result + "\n" * missing

            text, matched = pattern.subn(replacement, text)
        else:
            text, matched = pattern.subn(placeholder, text)
        count += matched
    return RedactResult(text, count)
