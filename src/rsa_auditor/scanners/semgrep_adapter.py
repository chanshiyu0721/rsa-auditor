"""Optional Semgrep augmentation using only packaged rules and isolated snapshots."""

from __future__ import annotations

from functools import lru_cache
from importlib.resources import files
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
from typing import Callable

from ..fingerprints import statement_feature
from ..security.redactor import redact_text
from .base import ScanResult, Source


_RULES = {
    "rsa-auditor-python-rsa": ("python", "RSA", "rsa.generate_private_key", "cryptography", "key_generation"),
    "rsa-auditor-go-rsa-sign": ("go", "RSA", "rsa.SignPKCS1v15", "crypto/rsa", "signature"),
}
_EXTENSIONS = {".py", ".go"}


def _isolated_environment(target: Path, scratch: Path) -> dict[str, str]:
    keys = ("SystemRoot", "SystemDrive", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL")
    env = {key: os.environ[key] for key in keys if key in os.environ}
    path_entries = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not Path(entry).is_absolute():
            continue
        try:
            candidate = Path(entry).resolve()
            if not candidate.is_relative_to(target):
                path_entries.append(entry)
        except (OSError, RuntimeError):
            continue
    env.update(
        PATH=os.pathsep.join(path_entries),
        TMPDIR=str(scratch),
        TMP=str(scratch),
        TEMP=str(scratch),
        XDG_CONFIG_HOME=str(scratch),
        XDG_CACHE_HOME=str(scratch),
        SEMGREP_SETTINGS_FILE=str(scratch / "settings.yml"),
        SEMGREP_SEND_METRICS="off",
        SEMGREP_ENABLE_VERSION_CHECK="0",
        SEMGREP_ENABLE_LOG_FILE="false",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
    )
    return env


def _rule(check_id: object) -> tuple[str, str, str, str, str] | None:
    if not isinstance(check_id, str):
        return None
    return _RULES.get(check_id.rsplit(".", 1)[-1])


def run_semgrep(
    target: Path,
    candidates: list[Path],
    read_source: Callable[[Path], Source],
) -> tuple[ScanResult, bool]:
    executable = shutil.which("semgrep")
    if executable is None:
        return ScanResult(warnings=["Semgrep unavailable (semgrep_skipped=True)"]), True
    try:
        resolved_executable = Path(executable).resolve(strict=True)
        temp_parent = Path(tempfile.gettempdir()).resolve(strict=True)
        if resolved_executable.is_relative_to(target) or temp_parent.is_relative_to(target):
            return ScanResult(warnings=["Semgrep isolation unavailable (semgrep_skipped=True)"]), True
        with tempfile.TemporaryDirectory(prefix="rsa-auditor-semgrep-", dir=temp_parent) as directory:
            return _run(resolved_executable, target, Path(directory), candidates, read_source)
    except (OSError, ValueError, subprocess.SubprocessError):
        return ScanResult(warnings=["Semgrep local scan failed (semgrep_skipped=True)"]), True


def _run(
    executable: Path,
    target: Path,
    scratch: Path,
    candidates: list[Path],
    read_source: Callable[[Path], Source],
) -> tuple[ScanResult, bool]:
    tree = scratch / "sources"
    tree.mkdir()
    rules = files("rsa_auditor.scanners").joinpath("rules", "crypto.yml").read_text(encoding="utf-8")
    rules_path = scratch / "crypto.yml"
    rules_path.write_text(rules, encoding="utf-8")
    allowed_paths: set[str] = set()
    for candidate in candidates:
        if candidate.suffix.casefold() not in _EXTENSIONS:
            continue
        try:
            source = read_source(candidate)
        except (OSError, ValueError):
            continue
        staged = tree / source.relative
        staged.parent.mkdir(parents=True, exist_ok=True)
        # Evidence lines mask embedded PEM material without moving Semgrep line numbers.
        staged.write_text("\n".join(source.evidence_lines) + "\n", encoding="utf-8", newline="\n")
        allowed_paths.add(source.relative)
    if not allowed_paths:
        return ScanResult(warnings=["Semgrep has no eligible files (semgrep_skipped=True)"]), True
    command = [
        str(executable), "scan", "--config", str(rules_path),
        "--metrics=off", "--disable-version-check", "--no-git-ignore",
        "--json", "--quiet", "--jobs", "1", ".",
    ]
    finished = subprocess.run(
        command, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
        env=_isolated_environment(target, scratch), cwd=tree, timeout=120,
    )
    if finished.returncode != 0:
        return ScanResult(warnings=["Semgrep local scan failed (semgrep_skipped=True)"]), True
    payload = json.loads(finished.stdout)
    if not isinstance(payload, dict):
        raise ValueError("Invalid Semgrep output")
    result = ScanResult()

    @lru_cache(maxsize=1)
    def staged_evidence(relative: str) -> tuple[Source, list[str]]:
        path = tree / relative
        source = Source(path, relative, path.read_bytes().decode("utf-8"))
        redacted = redact_text(source.text, preserve_lines=True).text.splitlines()
        return source, redacted

    for hit in payload.get("results", ()):
        if not isinstance(hit, dict):
            continue
        rule = _rule(hit.get("check_id"))
        if rule is None:
            continue
        relative = PurePosixPath(str(hit.get("path", "")).replace("\\", "/")).as_posix()
        if relative not in allowed_paths:
            continue
        line = hit.get("start", {}).get("line")
        end_line = hit.get("end", {}).get("line", line)
        if type(line) is not int or type(end_line) is not int or line < 1 or end_line < line:
            continue
        source, redacted = staged_evidence(relative)
        if line > len(source.line_starts) or end_line > len(source.line_starts):
            continue
        language, algorithm, symbol, library, usage = rule
        finding = source.finding(
            line=line, end_line=end_line, scanner="semgrep", language=language,
            symbol_name=symbol, asset_type="algorithm", algorithm=algorithm, library=library,
            usage_hint=usage, confidence="medium",
        )
        result.findings.append(finding)
        result.statement_features[finding.finding_id] = statement_feature(
            "\n".join(redacted[line - 1:end_line]), language,
        )
    if payload.get("errors"):
        result.warnings.append("Semgrep returned local parsing or rule errors")
    return result, False
