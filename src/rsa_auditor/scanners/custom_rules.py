"""Load bounded, declarative YAML rules for local, redacted source evidence."""

from __future__ import annotations

from dataclasses import dataclass, field
import io
import os
from pathlib import Path
import re
import stat
from time import monotonic
import tokenize

import regex
import yaml

from rsa_auditor.models import AssetType, Confidence
from rsa_auditor.security.redactor import redact_text

from .base import ScanResult, Source, strip_c_comments
from .js_ts_scanner import _tokenize as _js_tokens


_MAX_POLICY_BYTES = 64 * 1024
_MAX_RULES = 64
_MAX_YAML_DEPTH = 8
_MAX_YAML_EVENTS = 4096
_MAX_PATTERN_CHARS = 2048
_MAX_GROUPS = 32
_MAX_REPEAT = 2048
_MAX_SOURCE_CHARS = 512 * 1024
_MAX_RULE_MATCHES = 128
_MAX_FILE_MATCHES = 512
_RULE_TIMEOUT_SECONDS = 0.03
_FILE_BUDGET_SECONDS = 0.25
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_LANGUAGES = {
    ".py": "python", ".go": "go", ".java": "java", ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".mts": "typescript", ".cts": "typescript",
}
_ALLOWED_LANGUAGES = frozenset(_LANGUAGES.values())
_FIELDS = frozenset({"id", "languages", "pattern", "algorithm", "asset_type", "usage_hint", "library", "confidence"})
_REQUIRED = _FIELDS - {"library", "confidence"}
_ASSETS = {"algorithm", "certificate", "protocol", "related-crypto-material"}
_CONFIDENCE = {"high", "medium", "low"}
_ID = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")
_ALGORITHM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+\-/ :]{0,127}\Z")
_USAGE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_LIBRARY = re.compile(r"[@A-Za-z0-9][A-Za-z0-9_.@+:/-]{0,127}\Z")
_REPEAT = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")
_REGEX_EXTENSIONS = re.compile(r"\(\?(?:[RrV&0-9(]|P>|[bepw]+\))|\(\*|\\[Kg]|\{[^{}\n]*[eids]<")
_COMMENT_SPAN = re.compile(r"[^\r\n]")


@dataclass(frozen=True, slots=True)
class CustomRule:
    rule_id: str
    languages: frozenset[str]
    pattern: regex.Pattern = field(repr=False)
    algorithm: str
    asset_type: AssetType
    usage_hint: str
    library: str | None
    confidence: Confidence


def custom_rule_language(path: Path) -> str | None:
    return _LANGUAGES.get(path.suffix.casefold())


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE)


def _read_policy(path: Path) -> str:
    absolute = path.absolute()
    try:
        if any(_linked(parent.lstat()) for parent in absolute.parents):
            raise ValueError("custom rules file must not traverse links")
        info = absolute.lstat()
        if _linked(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise ValueError("custom rules must be a regular file without links")
        if info.st_size > _MAX_POLICY_BYTES:
            raise ValueError("custom rules file exceeds the 64 KiB limit")
        flags = os.O_RDONLY
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(absolute, flags), "rb") as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise ValueError("custom rules file changed during read")
            data = handle.read(_MAX_POLICY_BYTES + 1)
    except OSError:
        raise ValueError("could not read custom rules file") from None
    if len(data) > _MAX_POLICY_BYTES:
        raise ValueError("custom rules file exceeds the 64 KiB limit")
    try:
        return data.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("custom rules file must use UTF-8") from None


class _StrictYamlLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError("custom rules YAML keys must be unique strings")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def _bounded_yaml(text: str) -> object:
    depth = 0
    try:
        for number, event in enumerate(yaml.parse(text), 1):
            if number > _MAX_YAML_EVENTS:
                raise ValueError("custom rules YAML structure is too large")
            if getattr(event, "anchor", None) is not None or getattr(event, "tag", None) is not None:
                raise ValueError("custom rules YAML does not permit anchors, aliases or explicit tags")
            if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
                depth += 1
                if depth > _MAX_YAML_DEPTH:
                    raise ValueError("custom rules YAML exceeds the depth limit")
            elif isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                depth -= 1
        return yaml.load(text, Loader=_StrictYamlLoader)
    except (yaml.YAMLError, RecursionError, OverflowError):
        raise ValueError("invalid custom rules YAML") from None


def _label(entry: dict, field_name: str, expression: re.Pattern[str], position: int) -> str:
    value = entry[field_name]
    if (
        not isinstance(value, str) or value != value.strip() or not expression.fullmatch(value)
        or redact_text(value).redacted_count
    ):
        raise ValueError(f"custom rule #{position} has an invalid {field_name}")
    return value


def _compile(pattern: object, position: int) -> regex.Pattern:
    if not isinstance(pattern, str) or not pattern or len(pattern) > _MAX_PATTERN_CHARS or "\x00" in pattern:
        raise ValueError(f"custom rule #{position} has an invalid pattern length or type")
    if _REGEX_EXTENSIONS.search(pattern):
        raise ValueError(f"custom rule #{position} uses unsupported regex features")
    for repeat in _REPEAT.finditer(pattern):
        if any(bound and (len(bound) > 4 or int(bound) > _MAX_REPEAT) for bound in repeat.groups()):
            raise ValueError(f"custom rule #{position} exceeds the regex repeat limit")
    try:
        compiled = regex.compile(pattern, regex.MULTILINE | regex.VERSION0)
        if compiled.groups > _MAX_GROUPS or compiled.search("", timeout=_RULE_TIMEOUT_SECONDS):
            raise ValueError(f"custom rule #{position} has excessive groups or can match empty input")
    except (regex.error, RecursionError, OverflowError, TimeoutError):
        raise ValueError(f"custom rule #{position} has an invalid regex") from None
    return compiled


def load_custom_rules(path: Path) -> tuple[CustomRule, ...]:
    """Read and validate a local policy file. No rule can execute project code."""
    document = _bounded_yaml(_read_policy(path))
    if not isinstance(document, dict) or set(document) != {"rules"} or not isinstance(document["rules"], list):
        raise ValueError("custom rules YAML must contain only a rules list")
    entries = document["rules"]
    if not 1 <= len(entries) <= _MAX_RULES:
        raise ValueError("custom rules YAML must contain between 1 and 64 rules")
    rules: list[CustomRule] = []
    seen: set[str] = set()
    for position, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or not _REQUIRED <= set(entry) <= _FIELDS:
            raise ValueError(f"custom rule #{position} has missing or unsupported fields")
        rule_id = _label(entry, "id", _ID, position)
        if rule_id in seen:
            raise ValueError(f"custom rule #{position} has a duplicate ID")
        seen.add(rule_id)
        languages = entry["languages"]
        if (
            not isinstance(languages, list) or not languages
            or any(not isinstance(language, str) or language not in _ALLOWED_LANGUAGES for language in languages)
            or len(languages) != len(set(languages))
        ):
            raise ValueError(f"custom rule #{position} has invalid languages")
        asset_type = entry["asset_type"]
        if not isinstance(asset_type, str) or asset_type not in _ASSETS:
            raise ValueError(f"custom rule #{position} has an invalid asset_type")
        confidence = entry.get("confidence", "medium")
        if not isinstance(confidence, str) or confidence not in _CONFIDENCE:
            raise ValueError(f"custom rule #{position} has an invalid confidence")
        rules.append(CustomRule(
            rule_id=rule_id,
            languages=frozenset(languages),
            pattern=_compile(entry["pattern"], position),
            algorithm=_label(entry, "algorithm", _ALGORITHM, position),
            asset_type=asset_type,
            usage_hint=_label(entry, "usage_hint", _USAGE, position),
            library=_label(entry, "library", _LIBRARY, position) if entry.get("library") is not None else None,
            confidence=confidence,
        ))
    return tuple(rules)


def _strip_python_comments(source: Source) -> str:
    pieces: list[str] = []
    previous = 0
    for token in tokenize.generate_tokens(io.StringIO(source.text).readline):
        if token.type == tokenize.COMMENT:
            first = source.line_starts[token.start[0] - 1] + token.start[1]
            last = source.line_starts[token.end[0] - 1] + token.end[1]
            pieces.append(source.text[previous:first])
            pieces.append(_COMMENT_SPAN.sub(" ", source.text[first:last]))
            previous = last
    pieces.append(source.text[previous:])
    return "".join(pieces)


def _strip_js_comments(text: str) -> str:
    chunks: list[str] = []
    previous = 0
    for token in _js_tokens(text):
        chunks.append(_COMMENT_SPAN.sub(" ", text[previous:token.start]))
        chunks.append(text[token.start:token.end])
        previous = token.end
    chunks.append(_COMMENT_SPAN.sub(" ", text[previous:]))
    return "".join(chunks)


def scan_custom_rules(source: Source, language: str, rules: tuple[CustomRule, ...]) -> ScanResult:
    """Apply selected patterns only to comment-masked, locally redacted evidence."""
    relevant = [(number, rule) for number, rule in enumerate(rules, 1) if language in rule.languages]
    result = ScanResult()
    if not relevant:
        return result

    def incomplete(message: str) -> None:
        relative = redact_text(source.relative).text[:240]
        result.warnings.append(f"{relative}: {message}")
        result.parse_failed = True

    if len(source.text) > _MAX_SOURCE_CHARS:
        incomplete("custom rules skipped because source exceeds the size limit")
        return result
    # Redact before stripping comments so even commented PEM boundaries can
    # safeguard a block with otherwise unrecognized contents between them.
    redacted = redact_text(source.text, preserve_lines=True)
    protected = Source(source.path, source.relative, redacted.text)
    try:
        if language == "python":
            cleaned = _strip_python_comments(protected)
        elif language in {"javascript", "typescript"}:
            cleaned = _strip_js_comments(protected.text)
        else:
            cleaned = strip_c_comments(protected.text)
    except (tokenize.TokenError, SyntaxError, UnicodeError, RecursionError):
        incomplete("custom rules skipped because comments could not be masked")
        return result

    evidence = Source(source.path, source.relative, cleaned)
    deadline = monotonic() + _FILE_BUDGET_SECONDS
    records = 0
    for number, rule in relevant:
        remaining = deadline - monotonic()
        if remaining <= 0:
            incomplete("custom rules scan reached the per-file time limit")
            break
        lines: set[int] = set()
        try:
            for index, match in enumerate(rule.pattern.finditer(
                evidence.text, timeout=min(remaining, _RULE_TIMEOUT_SECONDS)
            )):
                if records >= _MAX_FILE_MATCHES:
                    incomplete("custom rules scan reached the per-file match limit")
                    return result
                if index >= _MAX_RULE_MATCHES:
                    incomplete(f"custom rule #{number} reached the match limit")
                    break
                if monotonic() >= deadline:
                    incomplete("custom rules scan reached the per-file time limit")
                    return result
                first, stop = match.span()
                if first >= stop:
                    continue
                line = evidence.line_at(first)
                if line in lines:
                    continue
                lines.add(line)
                result.findings.append(evidence.finding(
                    line=line,
                    end_line=evidence.line_at(stop - 1),
                    scanner="custom_rules",
                    language=language,
                    symbol_name=rule.rule_id,
                    asset_type=rule.asset_type,
                    algorithm=rule.algorithm,
                    usage_hint=rule.usage_hint,
                    library=rule.library,
                    confidence=rule.confidence,
                ))
                records += 1
        except TimeoutError:
            incomplete(f"custom rule #{number} timed out")
    return result
