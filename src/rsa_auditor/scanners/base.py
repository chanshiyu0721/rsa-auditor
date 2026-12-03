"""Evidence construction and parsing helpers shared by local scanners."""

from __future__ import annotations

from abc import ABC, abstractmethod
from bisect import bisect_right
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import import_module
from pathlib import Path, PurePosixPath
import re

from rsa_auditor.models import RawFinding


_TEST_PATH_TOKEN = re.compile(r"(^|[-_.])(test|tests|mock|mocks|fixtures)(?=[-_.]|$)", re.I)
_PRIVATE_BLOCK = re.compile(
    r"(?im)^.*?-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
    r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----[^\r\n]*|\Z)"
)
_C_COMMENTS_OR_STRINGS = re.compile(
    r"""//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|"""
    r""""(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\x60[^\x60]*\x60"""
)
_QUOTED = re.compile(r"""\"(?:\\[\s\S]|[^"\\])*\"|'(?:\\[\s\S]|[^'\\])*'|\x60[^\x60]*\x60""")


def is_test_path(relative: str) -> bool:
    return any(_TEST_PATH_TOKEN.search(part) for part in PurePosixPath(relative).parts)


@dataclass(frozen=True)
class Source:
    """A bounded text snapshot with character offsets and safe evidence slices."""

    path: Path
    relative: str
    text: str
    line_starts: tuple[int, ...] = field(init=False, repr=False)
    evidence_lines: tuple[str, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "line_starts", (0, *(match.end() for match in re.finditer("\n", self.text)))
        )
        safe = _PRIVATE_BLOCK.sub(
            lambda match: "[REDACTED_PRIVATE_KEY_BLOCK]" + "\n" * match[0].count("\n"),
            self.text,
        )
        object.__setattr__(self, "evidence_lines", tuple(safe.splitlines()))

    def line_at(self, offset: int) -> int:
        return bisect_right(self.line_starts, offset)

    def excerpt(self, first: int, last: int) -> str:
        return "\n".join(self.evidence_lines[max(0, first - 1):max(1, last)])

    def finding(
        self,
        *,
        line: int,
        end_line: int | None = None,
        enclosing_context: str | None = None,
        **evidence,
    ) -> RawFinding:
        last = end_line if end_line is not None else line
        return RawFinding.from_evidence(
            file_path=self.relative,
            start_line=line,
            end_line=last,
            code_snippet=self.excerpt(line - 3, line + 3),
            enclosing_context=(
                enclosing_context if enclosing_context is not None
                else self.excerpt(line - 6, min(line + 12, line + 33))
            ),
            is_test_path=is_test_path(self.relative),
            **evidence,
        )


@dataclass
class ScanResult:
    findings: list[RawFinding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    parser_mode: str | None = None
    parse_failed: bool = False
    statement_features: dict[str, str] = field(default_factory=dict, repr=False)


class BaseScanner(ABC):
    @abstractmethod
    def supports(self, path: Path) -> bool:
        """Return whether the scanner supports the supplied path."""

    @abstractmethod
    def scan(self, source: Source) -> ScanResult:
        """Scan a text snapshot without modifying it or its directory."""


def _blank(text: str) -> str:
    return re.sub(r"[^\r\n]", " ", text)


def strip_c_comments(text: str) -> str:
    """Mask comments without moving offsets or confusing quoted comment markers."""
    return _C_COMMENTS_OR_STRINGS.sub(
        lambda match: _blank(match[0]) if match[0].startswith(("//", "/*")) else match[0],
        text,
    )


def code_only(text: str) -> str:
    """Mask quoted literals when finding code tokens or balancing braces."""
    return _QUOTED.sub(lambda match: _blank(match[0]), text)


@lru_cache(maxsize=8)
def _tree_parser(language_name: str):
    try:
        tree_sitter = import_module("tree_sitter")
        grammar = import_module(f"tree_sitter_{language_name}")
        language_loader = grammar.language_typescript if language_name == "typescript" else grammar.language
        return tree_sitter.Parser(tree_sitter.Language(language_loader()))
    except (ImportError, AttributeError, TypeError, ValueError, RuntimeError, OSError):
        return None


@dataclass(frozen=True)
class CLikeSource:
    source: Source
    text: str
    mode: str
    tree: object | None = None
    parse_failed: bool = False

    def _node(self, offset: int):
        byte_offset = len(self.source.text[:offset].encode("utf-8"))
        return self.tree.root_node.descendant_for_byte_range(byte_offset, byte_offset + 1)

    def has_structure(self, offset: int, *types: str) -> bool:
        if self.tree is None:
            return True
        node = self._node(offset)
        while node is not None:
            if node.type in types:
                return True
            node = node.parent
        return False

    def context(self, offset: int) -> str:
        line = self.source.line_at(offset)
        if self.tree is not None:
            node = self._node(offset)
            scope_types = {
                "function_declaration", "function_definition", "function_expression",
                "arrow_function", "generator_function_declaration", "method_definition",
                "method_declaration", "constructor_declaration", "class_declaration",
                "composite_literal", "struct_specifier",
            }
            while node is not None:
                if node.type in scope_types:
                    start = node.start_point.row + 1
                    end = node.end_point.row + 1
                    return _bounded_scope(self.source, start, end, line)
                node = node.parent
        else:
            # Analyze a bounded local window to avoid rescanning the entire file for each hit.
            first = max(1, line - 40)
            last = min(len(self.source.line_starts), line + 40)
            start_offset = self.source.line_starts[first - 1]
            end_offset = self.source.line_starts[last] if last < len(self.source.line_starts) else len(self.text)
            local = code_only(self.text[start_offset:end_offset])
            open_braces: list[int] = []
            for match in re.finditer(r"[{}]", local[:offset - start_offset]):
                if match[0] == "{":
                    open_braces.append(start_offset + match.start())
                elif open_braces:
                    open_braces.pop()
            if open_braces:
                start = self.source.line_at(open_braces[-1])
                signature_line = start
                if not self.source.excerpt(start, start).split("{", 1)[0].strip():
                    signature_line = max(1, start - 1)
                return _bounded_scope(self.source, signature_line, last, line)
        return self.source.excerpt(line - 5, line + 12)


def _bounded_scope(source: Source, first: int, last: int, line: int) -> str:
    if last - first < 40:
        return source.excerpt(first, last)
    prefix = source.excerpt(first, first + 2)
    if line <= first + 39:
        return source.excerpt(first, first + 39)
    return prefix + "\n...\n" + source.excerpt(max(first + 3, line - 16), min(last, line + 19))


def c_like_source(source: Source, language_name: str) -> CLikeSource:
    """Use Tree-sitter for lexical and scope evidence when its grammar is usable."""
    parser = _tree_parser(language_name)
    if parser is not None:
        encoded = source.text.encode("utf-8")
        tree = parser.parse(encoded)
        if not tree.root_node.has_error:
            # Convert byte spans to character spans without shifting match offsets.
            chunks: list[str] = []
            last = 0
            stack = [tree.root_node]
            while stack:
                node = stack.pop()
                if node.type in {"comment", "line_comment", "block_comment"}:
                    chunks.append(encoded[last:node.start_byte].decode("utf-8"))
                    chunks.append(_blank(encoded[node.start_byte:node.end_byte].decode("utf-8")))
                    last = node.end_byte
                else:
                    stack.extend(reversed(node.named_children))
            chunks.append(encoded[last:].decode("utf-8"))
            return CLikeSource(source, "".join(chunks), "tree_sitter", tree)
    return CLikeSource(source, strip_c_comments(source.text), "regex_fallback", parse_failed=parser is not None)


_CURVES = {
    "p224": ("P224", "secp224r1", 224),
    "curvep224": ("P224", "secp224r1", 224),
    "secp224r1": ("P224", "secp224r1", 224),
    "p256": ("P256", "secp256r1", 256),
    "curvep256": ("P256", "secp256r1", 256),
    "nistp256": ("P256", "secp256r1", 256),
    "nist256p": ("P256", "secp256r1", 256),
    "prime256v1": ("P256", "secp256r1", 256),
    "secp256r1": ("P256", "secp256r1", 256),
    "secp256k1": ("secp256k1", "secp256k1", 256),
    "p384": ("P384", "secp384r1", 384),
    "curvep384": ("P384", "secp384r1", 384),
    "nistp384": ("P384", "secp384r1", 384),
    "nist384p": ("P384", "secp384r1", 384),
    "secp384r1": ("P384", "secp384r1", 384),
    "p521": ("P521", "secp521r1", 521),
    "curvep521": ("P521", "secp521r1", 521),
    "nistp521": ("P521", "secp521r1", 521),
    "nist521p": ("P521", "secp521r1", 521),
    "secp521r1": ("P521", "secp521r1", 521),
    "x25519": ("X25519", "X25519", 255),
    "x448": ("X448", "X448", 448),
    "x25519mlkem768": ("X25519MLKEM768", "X25519MLKEM768", None),
    "secp256r1mlkem768": ("SecP256r1MLKEM768", "SecP256r1MLKEM768", None),
    "secp384r1mlkem1024": ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024", None),
    "x25519kyber768draft00": ("X25519Kyber768Draft00", "X25519Kyber768Draft00", None),
}


def curve_parameters(token: str) -> tuple[str, str, int | None] | None:
    name = re.sub(r"[^a-z0-9]+", "", token.casefold().removeprefix("nid_"))
    return _CURVES.get(name)


def tls_curve_evidence(token: str, *, pinned: bool) -> dict:
    parameters = curve_parameters(token)
    if parameters is None:
        return {}
    name, curve, bits = parameters
    hybrid = "MLKEM" in name or "Kyber" in name
    return {
        "algorithm": name if hybrid else f"ECDH-{name}",
        "key_size": bits,
        "curve": curve,
        "usage_hint": "tls_curve_pinning" if pinned else "key_exchange",
        "asset_type": "algorithm",
    }


def occurrence(source: CLikeSource, match: re.Match, **evidence) -> RawFinding:
    line = source.source.line_at(match.start())
    return source.source.finding(
        line=line,
        end_line=source.source.line_at(max(match.start(), match.end() - 1)),
        enclosing_context=source.context(match.start()),
        **evidence,
    )
