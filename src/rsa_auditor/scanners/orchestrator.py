"""Read-only traversal, scan coverage, and evidence reconciliation."""

from __future__ import annotations

from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
import os
import stat

from rsa_auditor.fingerprints import assign_fingerprints, statement_feature
from rsa_auditor.models import DependencyEvidence, RawFinding, ScanSummary
from rsa_auditor.security.redactor import redact_text

from .base import Source
from .cert_scanner import CertificateScanner
from .config_scanner import ConfigScanner, DependencyScanner
from .custom_rules import CustomRule, custom_rule_language, scan_custom_rules
from .go_scanner import GoScanner
from .java_c_scanner import JavaCScanner
from .js_ts_scanner import JsTsScanner
from .python_scanner import PythonScanner
from .semgrep_adapter import run_semgrep


_EXCLUDED = {
    ".git", ".hg", ".svn", ".venv", "venv", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".rsa_auditor_cache", "node_modules",
}
_MAX_BYTES = 4 * 1024 * 1024
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_READ_FAILURES = {
    "linked or non-regular file skipped": "linked_or_non_regular",
    "linked path skipped": "linked_or_non_regular",
    "file changed during traversal": "linked_or_non_regular",
    "file exceeds 4 MiB scan limit": "size_limit",
    "source encoding is not UTF-8": "non_utf8",
    "binary content skipped": "non_utf8",
}


def _linked(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & _REPARSE)


def _root(path: Path) -> Path:
    absolute = path.absolute()
    for component in (absolute, *absolute.parents):
        if _linked(component.lstat()):
            raise ValueError("scan target must not be a symbolic link or junction")
    if not absolute.is_dir():
        raise ValueError("scan target must be a directory")
    return absolute.resolve(strict=True)


def _excluded(relative: str, patterns: tuple[str, ...]) -> bool:
    path = PurePosixPath(relative)
    return path.name.casefold() in _EXCLUDED or any(
        fnmatchcase(relative, pattern) or (
            pattern.startswith("**/") and fnmatchcase(relative, pattern[3:])
        ) or fnmatchcase(relative + "/", pattern) or (
            pattern.endswith("/**") and relative == pattern[:-3].rstrip("/")
        )
        for pattern in patterns
    )


def _coverage_path(relative: str) -> str:
    return " ".join(redact_text(relative).text.splitlines())


def _paths(root: Path, patterns: tuple[str, ...], warnings: list[str], unreadable: set[str]):
    def cannot_read(relative: str) -> None:
        unreadable.add(relative)
        warnings.append(f"{_coverage_path(relative)}: directory could not be read")

    def walk_error(error: OSError) -> None:
        path = Path(error.filename) if error.filename else root
        relative = path.relative_to(root).as_posix() if path.is_relative_to(root) else "."
        cannot_read(relative)

    for directory, subfolders, names in os.walk(root, topdown=True, onerror=walk_error, followlinks=False):
        folder = Path(directory)
        allowed = []
        for name in sorted(subfolders):
            candidate = folder / name
            relative = candidate.relative_to(root).as_posix()
            if _excluded(relative, patterns):
                continue
            try:
                if _linked(candidate.lstat()):
                    warnings.append(f"{relative}: linked directory skipped")
                else:
                    allowed.append(name)
            except OSError:
                cannot_read(relative)
        subfolders[:] = allowed
        for name in sorted(names):
            candidate = folder / name
            if not _excluded(candidate.relative_to(root).as_posix(), patterns):
                yield candidate


def _read(root: Path, path: Path) -> bytes:
    info = path.lstat()
    if _linked(info) or not stat.S_ISREG(info.st_mode):
        raise ValueError("linked or non-regular file skipped")
    if info.st_size > _MAX_BYTES:
        raise ValueError("file exceeds 4 MiB scan limit")
    resolved = path.resolve(strict=True)
    if resolved != path or not resolved.is_relative_to(root):
        raise ValueError("linked path skipped")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as opened:
        actual = os.fstat(opened.fileno())
        if not stat.S_ISREG(actual.st_mode) or (actual.st_dev, actual.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError("file changed during traversal")
        data = opened.read(_MAX_BYTES + 1)
    if len(data) > _MAX_BYTES:
        raise ValueError("file exceeds 4 MiB scan limit")
    return data


def _text_source(root: Path, path: Path, data: bytes) -> Source:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("source encoding is not UTF-8") from None
    if "\0" in text:
        raise ValueError("binary content skipped")
    return Source(path, path.relative_to(root).as_posix(), text)


class _VersionIndex:
    def __init__(self, dependencies: list[DependencyEvidence]):
        self._declarations: dict[tuple[PurePosixPath, str], set[str | None]] = defaultdict(set)
        for dependency in dependencies:
            if dependency.definition != "docker_base_image":
                directory = PurePosixPath(dependency.file_path).parent
                self._declarations[directory, dependency.library].add(dependency.version)

    def add_version(self, finding: RawFinding) -> RawFinding:
        library = finding.library
        if not library or finding.library_version is not None:
            return finding
        key = "go" if library.startswith("crypto/") else library
        for directory in PurePosixPath(finding.file_path).parents:
            versions = self._declarations.get((directory, key))
            if versions:
                if len(versions) == 1 and None not in versions:
                    return finding.model_copy(update={"library_version": next(iter(versions))})
                break
        return finding


def scan_repository(
    root: Path, *, exclude: tuple[str, ...] = (), skip_files: tuple[str, ...] = (),
    custom_rules: tuple[CustomRule, ...] = (),
) -> tuple[list[RawFinding], ScanSummary]:
    """Scan supported local files in a directory, returning assets and coverage evidence."""
    root = _root(root)
    exclude = tuple(pattern.replace("\\", "/") for pattern in exclude)
    excluded_files = frozenset(skip_files)
    go_scanner = GoScanner()
    scanners = (PythonScanner(), go_scanner, JavaCScanner(), JsTsScanner(), ConfigScanner())
    certificate = CertificateScanner()
    dependencies_scanner = DependencyScanner()
    warnings: list[str] = []
    parser_modes: Counter[str] = Counter()
    dependencies: list[DependencyEvidence] = []
    findings: list[RawFinding] = []
    custom_findings: list[RawFinding] = []
    statement_features: dict[str, str] = {}
    files_discovered = 0
    skipped_files: list[str] = []
    unreadable_directories: set[str] = set()
    supplement_candidates: list[Path] = []

    def skip(relative: str, category: str) -> None:
        skipped_files.append(f"{_coverage_path(relative)}: {category}")

    for path in _paths(root, exclude, warnings, unreadable_directories):
        relative = path.relative_to(root).as_posix()
        if relative in excluded_files:
            continue
        scanner = next((item for item in scanners if item.supports(path)), None)
        is_certificate = certificate.supports(path)
        is_dependency = dependencies_scanner.supports(path)
        if scanner is None and not is_certificate and not is_dependency:
            continue
        files_discovered += 1
        try:
            results = []
            parse_failed = False
            source = None
            if is_certificate and path.suffix.casefold() == ".key":
                # Preserve presence metadata without opening private-key files.
                info = path.lstat()
                if _linked(info) or not stat.S_ISREG(info.st_mode):
                    raise ValueError("linked or non-regular file skipped")
                data = b""
            else:
                data = _read(root, path)
            if is_certificate:
                results.append(certificate.scan(relative, data))
            else:
                source = _text_source(root, path, data)
                if is_dependency:
                    versions, errors = dependencies_scanner.scan(source)
                    dependencies.extend(versions)
                    warnings.extend(errors)
                    parser_modes["dependency_manifest"] += 1
                    parse_failed = bool(errors)
                if scanner is not None:
                    results.append(scanner.scan(source))
                    if path.suffix.casefold() in {".go", ".py"}:
                        supplement_candidates.append(path)
                if custom_rules and (language := custom_rule_language(path)):
                    custom = scan_custom_rules(source, language, custom_rules)
                    results.append(custom)
            redacted_lines = None
            if source is not None and any(result.findings for result in results):
                redacted_source = redact_text(source.text, preserve_lines=True)
                redacted_lines = redacted_source.text.split("\n")
            for result in results:
                warnings.extend(result.warnings)
                if result.parser_mode:
                    parser_modes[result.parser_mode] += 1
                parse_failed |= result.parse_failed
                for hit in result.findings:
                    destination = custom_findings if hit.scanner == "custom_rules" else findings
                    destination.append(hit)
                    if redacted_lines is not None:
                        statement = "\n".join(redacted_lines[hit.start_line - 1:hit.end_line])
                        statement_features[hit.finding_id] = statement_feature(statement, hit.language)
            if parse_failed:
                skip(relative, "parse_error")
        except OSError:
            warnings.append(f"{relative}: file could not be read")
            skip(relative, "unreadable")
        except ValueError as exc:
            # Never expose external parser diagnostics containing private file content.
            message = str(exc) if str(exc) in _READ_FAILURES else "local parse failed"
            warnings.append(f"{relative}: {message}")
            skip(relative, _READ_FAILURES.get(message, "parse_error"))
        except RecursionError:
            warnings.append(f"{relative}: input exceeded parser nesting limits")
            skip(relative, "parse_error")

    findings = go_scanner.with_package_usage(findings)
    supplemental, semgrep_skipped = run_semgrep(
        root, supplement_candidates, lambda path: _text_source(root, path, _read(root, path))
    )
    warnings.extend(supplemental.warnings)
    primary = {(item.file_path, item.start_line, item.algorithm) for item in findings}
    # A generic Semgrep RSA hit at a richer RSA-N occurrence is also redundant.
    for hit in supplemental.findings:
        path_line = (hit.file_path, hit.start_line)
        if (hit.file_path, hit.start_line, hit.algorithm) in primary:
            continue
        if hit.algorithm == "RSA" and any(
            (path, line) == path_line and algorithm.startswith("RSA-")
            for path, line, algorithm in primary
        ):
            continue
        findings.append(hit)
        if feature := supplemental.statement_features.get(hit.finding_id):
            statement_features[hit.finding_id] = feature
    primary = {(item.file_path, item.start_line, item.algorithm) for item in findings}
    for hit in custom_findings:
        location = (hit.file_path, hit.start_line, hit.algorithm)
        if location not in primary:
            findings.append(hit)
            primary.add(location)

    if parser_modes["regex_fallback"]:
        warnings.append(f'parser_mode="regex_fallback" used for {parser_modes["regex_fallback"]} file(s)')
    version_index = _VersionIndex(dependencies)
    unique = {item.finding_id: item for item in findings}
    assets = sorted(
        (version_index.add_version(item) for item in unique.values()),
        key=lambda item: (item.file_path, item.start_line, item.algorithm, item.symbol_name),
    )
    summary = ScanSummary(
        target_name=root.name or root.anchor,
        files_discovered=files_discovered,
        files_scanned=files_discovered - len(skipped_files),
        files_skipped=len(skipped_files),
        skipped_files=skipped_files,
        unreadable_directories=[_coverage_path(path) for path in sorted(unreadable_directories)],
        warnings=warnings,
        semgrep_skipped=semgrep_skipped,
        parser_modes=dict(sorted(parser_modes.items())),
        dependencies=sorted(dependencies, key=lambda item: (item.file_path, item.start_line, item.library)),
    )
    return assign_fingerprints(assets, statement_features), summary
