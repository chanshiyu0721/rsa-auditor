"""Verify coverage accounting and gate behavior without network or privileges."""

import json
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from rsa_auditor import cli
from rsa_auditor.auditor.cache import CACHE_FILENAME
from rsa_auditor.cli import app
from rsa_auditor.models import ScanSummary
from rsa_auditor.scanners import base, orchestrator, semgrep_adapter


def test_coverage_counts_supported_files_and_sanitizes_skip_reasons(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *_: None)
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / "not-source.log").write_bytes(b"\xff")
    (tmp_path / "excluded.py").write_bytes(b"\xff")
    (tmp_path / "rules.yaml").write_bytes(b"\xff")
    (tmp_path / "broken.py").write_text("hidden_content = [\n", encoding="utf-8")
    (tmp_path / "setup.cfg").write_text("hidden_content", encoding="utf-8")
    (tmp_path / "policy.yml").write_text("public: [hidden_content\n", encoding="utf-8")
    (tmp_path / "sk-synthetic_coverage_token.py").write_bytes(b"\xff")
    oversized = tmp_path / "large.py"
    with oversized.open("wb") as output:
        output.truncate(orchestrator._MAX_BYTES + 1)
    linked = tmp_path / "link.py"
    linked.touch()
    linked_stat = linked.lstat()
    original_linked = orchestrator._linked
    monkeypatch.setattr(orchestrator, "_linked", lambda stat: stat == linked_stat or original_linked(stat))
    (tmp_path / "unreadable.py").touch()
    read = orchestrator._read

    def try_read(root, path):
        if path.name == "unreadable.py":
            raise PermissionError("hidden_content")
        return read(root, path)

    monkeypatch.setattr(orchestrator, "_read", try_read)
    findings, summary = orchestrator.scan_repository(
        tmp_path, exclude=("excluded.py",), skip_files=("rules.yaml",),
    )
    assert findings == []
    assert (summary.files_discovered, summary.files_scanned, summary.files_skipped) == (8, 1, 7)
    assert set(summary.skipped_files) == {
        "broken.py: parse_error",
        "setup.cfg: parse_error",
        "policy.yml: parse_error",
        "[REDACTED_SECRET].py: non_utf8",
        "large.py: size_limit",
        "link.py: linked_or_non_regular",
        "unreadable.py: unreadable",
    }
    assert "hidden_content" not in summary.model_dump_json()


def test_parser_fallback_distinguishes_missing_parser_from_invalid_source(tmp_path, monkeypatch):
    (tmp_path / "service.js").write_text("const value = ;\n", encoding="utf-8")
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *_: None)
    monkeypatch.setattr(base, "_tree_parser", lambda *_: None)
    _, fallback = orchestrator.scan_repository(tmp_path)
    assert fallback.files_scanned == 1 and fallback.files_skipped == 0
    tree = SimpleNamespace(root_node=SimpleNamespace(has_error=True))
    monkeypatch.setattr(base, "_tree_parser", lambda *_: SimpleNamespace(parse=lambda _: tree))
    _, failed = orchestrator.scan_repository(tmp_path)
    assert failed.files_scanned == 0
    assert failed.skipped_files == ["service.js: parse_error"]


def test_coverage_cli_writes_reports_before_either_gate_and_rerenders(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *_: None)
    target = tmp_path / "source"
    target.mkdir()
    (target / "broken.py").write_text("broken = [\n", encoding="utf-8")
    (target / "auth.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import x25519\n"
        "key = x25519.X25519PrivateKey.generate()\n", encoding="utf-8",
    )
    runner = CliRunner()
    for index, flags, code in (
        (0, [], 0),
        (1, ["--strict-coverage"], 3),
        (2, ["--strict-coverage", "--fail-on", "P1"], 2),
    ):
        output = tmp_path / f"out-{index}"
        result = runner.invoke(app, ["scan", str(target), "--output-dir", str(output), "--sarif", *flags])
        assert result.exit_code == code, (result.output, result.exception)
        assert ("Coverage incomplete" in result.output) == bool(flags)
        assert all((output / name).is_file() for name in (
            "cbom.json", "audited_findings.json", "audit_report.md", "results.sarif",
        ))
        snapshot = json.loads((output / "audited_findings.json").read_text(encoding="utf-8"))
        assert snapshot["summary"]["skipped_files"] == ["broken.py: parse_error"]
        report = output / "audit_report.md"
        assert "发现 2 / 成功扫描 1 / 跳过 1" in report.read_text(encoding="utf-8")
        rerendered = output / "rerendered.md"
        replay = runner.invoke(app, ["report", str(output / "audited_findings.json"), "--output", str(rerendered)])
        assert replay.exit_code == 0, replay.output
        assert rerendered.read_bytes() == report.read_bytes()


def test_legacy_coverage_summary_and_cli_usage_errors():
    legacy = ScanSummary.model_validate({"target_name": "sample", "files_scanned": 3})
    assert (legacy.files_discovered, legacy.files_scanned, legacy.files_skipped) == (0, 3, 0)
    assert legacy.skipped_files == []
    invalid = CliRunner().invoke(app, ["scan", "--invalid-option"])
    assert invalid.exit_code == 1


def test_unreadable_subtree_fails_gate_without_inventing_file_counts(tmp_path, monkeypatch):
    root = tmp_path / "source"
    blocked = root / "blocked"
    blocked.mkdir(parents=True)
    (blocked / "hidden.py").touch()

    def inaccessible(path, *, topdown, onerror, followlinks):
        yield str(path), ["blocked"], []
        onerror(PermissionError(13, "forbidden", str(blocked)))

    monkeypatch.setattr(orchestrator.os, "walk", inaccessible)
    monkeypatch.setattr(semgrep_adapter.shutil, "which", lambda *_: None)
    output = tmp_path / "out"
    result = CliRunner().invoke(app, ["scan", str(root), "--output-dir", str(output), "--strict-coverage"])
    assert result.exit_code == 3, result.output
    summary = json.loads((output / "audited_findings.json").read_text(encoding="utf-8"))["summary"]
    assert summary["unreadable_directories"] == ["blocked"]
    assert summary["files_discovered"] == summary["files_skipped"] == 0


@pytest.mark.parametrize("flag", ["--rules-file", "--waivers"])
def test_policy_cannot_alias_the_model_cache(tmp_path, monkeypatch, flag):
    def unexpected_audit(*args, **kwargs):
        pytest.fail("scan must reject the policy alias before audit")

    monkeypatch.setattr(cli, "audit_findings", unexpected_audit)
    target = tmp_path / "source"
    target.mkdir()
    output = tmp_path / "out"
    policy = output / ".rsa_auditor_cache" / CACHE_FILENAME
    policy.parent.mkdir(parents=True)
    policy.write_text("a private local policy", encoding="utf-8")
    result = CliRunner().invoke(app, ["scan", str(target), "--output-dir", str(output), "--llm", flag, str(policy)])
    assert result.exit_code == 1, result.output
    assert "must be separate from scan outputs" in result.output
    assert policy.read_text(encoding="utf-8") == "a private local policy"
