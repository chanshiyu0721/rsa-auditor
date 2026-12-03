"""Compute line-independent fingerprints for deterministic scan evidence."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from functools import lru_cache
from hashlib import sha256
import json
import re

from .models import RawFinding
from .security.redactor import redact_text

_C_LIKE = {"go", "java", "c", "cpp", "c++", "javascript", "typescript", "js", "ts"}
_JS_LIKE = {"javascript", "typescript", "js", "ts"}
_HASH_COMMENTS = {"python", "nginx", "yaml", "toml", "dockerfile", "text"}
_LITERALS = (
    r'R"(?P<delimiter>[^\s()\\]{0,16})\([\s\S]*?\)(?P=delimiter)"'
    r'''|"""(?:\\[\s\S]|(?!""")[^\\])*"""|\x27\x27\x27(?:\\[\s\S]|(?!\x27\x27\x27)[^\\])*\x27\x27\x27'''
    r'''|"(?:\\[\s\S]|[^"\\])*"|\x27(?:\\[\s\S]|[^\x27\\])*\x27'''
)
_JS_REGEX = (
    r"(?:\A|(?<=[=(:,!\[?;{}])|(?<=\breturn)|(?<=\bthrow)|(?<=\bcase)|(?<=\byield))"
    r"[ \t]*/(?![/*])(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n])*\]|[^/\\[\r\n])+/[A-Za-z]*"
)
_TOKENS = r"|(?P<space>\s+)|\w+|[^\s]"


@lru_cache(maxsize=None)
def _lexer(language: str) -> re.Pattern[str]:
    comments = r"//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)" if language in _C_LIKE else ""
    # Nginx and YAML use hash comments, while // can be a Python operator or
    # part of an unquoted configuration URL.
    if language in _HASH_COMMENTS:
        comments = r"(?<!\S)\#[^\r\n]*" if language == "yaml" else r"\#[^\r\n]*"
    elif language == "xml":
        comments = r"<!--[\s\S]*?(?:-->|\Z)"
    backticks = r"\x60[^\x60]*\x60" if language == "go" else r"\x60(?:\\[\s\S]|[^\x60\\])*\x60"
    literals = _LITERALS + "|" + backticks + ("|" + _JS_REGEX if language in _JS_LIKE else "")
    comment_group = rf"|(?P<comment>{comments})" if comments else ""
    return re.compile(rf"(?P<literal>{literals}){comment_group}{_TOKENS}")


def normalize_statement(statement: str, language: str) -> tuple[str, ...]:
    """Redact first, then tokenize without comments or formatting whitespace."""
    text = redact_text(statement).text.replace("\r\n", "\n").replace("\r", "\n")
    return tuple(
        match.group().lstrip() if match.group("literal") else match.group()
        for match in _lexer(language.casefold()).finditer(text)
        if match.lastgroup not in {"comment", "space"}
    )


def statement_feature(statement: str, language: str) -> str:
    """Produce a sanitized statement feature while the source snapshot is available."""
    return json.dumps(normalize_statement(statement, language), ensure_ascii=False)


def _snippet_statement(finding: RawFinding) -> str:
    # Source.finding takes up to three preceding lines. The orchestrator can
    # supply the exact hit span, including any lines beyond that short excerpt.
    preceding = min(finding.start_line - 1, 3)
    length = finding.end_line - finding.start_line + 1
    snippet = redact_text(finding.code_snippet, preserve_lines=True).text
    lines = snippet.splitlines()
    return "\n".join(lines[preceding:preceding + length]) if len(lines) > preceding else snippet


def assign_fingerprints(
    findings: Iterable[RawFinding], statement_features: Mapping[str, str] | None = None,
) -> list[RawFinding]:
    """Assign fingerprints in source order, reusing any sanitized statement features."""
    output = list(findings)
    statement_features = statement_features or {}
    occurrences: Counter[tuple] = Counter()
    for index, finding in sorted(enumerate(output), key=lambda pair: (
        pair[1].file_path, pair[1].start_line, pair[1].end_line, pair[1].finding_id,
    )):
        feature = statement_features.get(finding.finding_id)
        if feature is None:
            feature = statement_feature(_snippet_statement(finding), finding.language)
        identity = (
            redact_text(finding.file_path).text,
            feature,
            finding.asset_type,
            redact_text(finding.algorithm).text,
            redact_text(finding.symbol_name).text,
        )
        # Number identical occurrences in physical order within their file.
        key = (finding.file_path, identity)
        occurrences[key] += 1
        value = json.dumps((*identity, occurrences[key]), ensure_ascii=False).encode("utf-8")
        output[index] = finding.model_copy(update={"fingerprint": sha256(value).hexdigest()[:16]})
    return output
