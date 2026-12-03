"""Local custom rules are bounded, deterministic and independent of repository execution."""

from pathlib import Path
import os

import pytest
from typer.testing import CliRunner

from rsa_auditor.cli import app
from rsa_auditor.scanners.base import Source
from rsa_auditor.scanners.custom_rules import (
    custom_rule_language, load_custom_rules, scan_custom_rules,
)


_VALID = """\
rules:
  - id: corp-rsa
    languages: [python, go, javascript, typescript, java, c, cpp]
    pattern: '\\bcorp_crypto\\.sign_rsa\\s*\\('
    algorithm: RSA-2048
    asset_type: algorithm
    usage_hint: signature
    library: corp_crypto
    confidence: high
"""


def _policy(folder: Path, text: str = _VALID) -> Path:
    path = folder / "rules.yml"
    path.write_text(text, encoding="utf-8")
    return path


def _source(path: str, text: str) -> Source:
    return Source(Path(path), path, text)


@pytest.mark.parametrize("suffix", [".py", ".go", ".mjs", ".mts", ".java", ".c", ".hpp"])
def test_rules_apply_to_supported_source_types_preserve_locations_and_ignore_comments(tmp_path, suffix):
    rules = load_custom_rules(_policy(tmp_path))
    path = f"src/crypto{suffix}"
    language = custom_rule_language(Path(path))
    assert language is not None
    if language == "python":
        text = "# corp_crypto.sign_rsa(ignored)\ncorp_crypto.sign_rsa(\n    payload,\n)\n"
    else:
        text = "/* corp_crypto.sign_rsa(ignored) */\ncorp_crypto.sign_rsa(\n    payload,\n);\n"
    result = scan_custom_rules(_source(path, text), language, rules)
    assert not result.warnings and not result.parse_failed
    assert len(result.findings) == 1
    asset = result.findings[0]
    assert (asset.file_path, asset.start_line, asset.end_line, asset.scanner, asset.symbol_name) == (
        path, 2, 2, "custom_rules", "corp-rsa",
    )
    assert (asset.algorithm, asset.asset_type, asset.usage_hint, asset.library, asset.confidence) == (
        "RSA-2048", "algorithm", "signature", "corp_crypto", "high",
    )


def test_js_comment_masking_keeps_evidence_after_regex_literals(tmp_path):
    rules = load_custom_rules(_policy(tmp_path))
    source = _source(
        "src/service.js",
        "const pattern = /[//]/; corp_crypto.sign_rsa(value); // corp_crypto.sign_rsa(ignored)\n",
    )
    result = scan_custom_rules(source, "javascript", rules)
    assert len(result.findings) == 1
    assert "ignored" not in result.findings[0].code_snippet
    assert not result.parse_failed


def test_custom_rules_see_redacted_text_and_do_not_leak_matching_input(tmp_path):
    hidden = """\
  - id: secret-trigger
    languages: [python, javascript]
    pattern: 'synthetic_payload_marker'
    algorithm: RSA-1024
    asset_type: algorithm
    usage_hint: signature
"""
    rules = load_custom_rules(_policy(tmp_path, _VALID + hidden))
    source = _source("src/service.py", (
        "private_key = '''\n"
        "synthetic_payload_marker\n"
        "'''\n"
        "corp_crypto.sign_rsa(payload)\n"
    ))
    js_source = _source("src/service.js", (
        "// -----BEGIN RSA PRIVATE KEY-----\n"
        "const name = 'synthetic_payload_marker';\n"
        "// -----END RSA PRIVATE KEY-----\n"
        "corp_crypto.sign_rsa(payload);\n"
    ))
    for evidence, language in ((source, "python"), (js_source, "javascript")):
        result = scan_custom_rules(evidence, language, rules)
        assert not result.warnings
        assert [(f.algorithm, f.start_line) for f in result.findings] == [("RSA-2048", 4)]
        asset = result.findings[0]
        assert "synthetic_payload_marker" not in asset.code_snippet + asset.enclosing_context


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (_VALID.replace("  - id:", "  - &ref id:"), "anchors"),
        ("rules: !!python/object/apply:posix.system [irrelevant]", "explicit tags"),
        (_VALID.replace("    confidence: high", "    confidence: high\n    confidence: low"), "unique strings"),
        (_VALID.replace("    confidence: high", "    evaluator: shell"), "unsupported fields"),
        (_VALID + _VALID.split("rules:\n")[1], "duplicate ID"),
        (_VALID.replace("    languages: [python, go, javascript, typescript, java, c, cpp]",
                        "    languages: [python, powershell]"), "invalid languages"),
        (_VALID.replace(r"\bcorp_crypto\.sign_rsa\s*\(", "a{10000000}"), "repeat limit"),
        (_VALID.replace(r"\bcorp_crypto\.sign_rsa\s*\(", "(?R)"), "unsupported regex"),
        (_VALID.replace(r"\bcorp_crypto\.sign_rsa\s*\(", "a*"), "match empty input"),
        (_VALID.replace(r"\bcorp_crypto\.sign_rsa\s*\(", "[secret-mark"), "invalid regex"),
        ("rules: " + "[" * 10 + "x" + "]" * 10, "depth limit"),
        ("#" + "X" * 65536, "64 KiB"),
        ("rules: []", "between 1 and 64"),
        ("rules:\n" + _VALID.split("rules:\n")[1] * 65, "between 1 and 64"),
    ],
)
def test_rejects_unsafe_or_invalid_policy_without_echoing_content(tmp_path, text, message):
    with pytest.raises(ValueError, match=message) as error:
        load_custom_rules(_policy(tmp_path, text))
    assert "secret-mark" not in str(error.value)


def test_rules_file_does_not_follow_file_aliases(tmp_path):
    original = _policy(tmp_path)
    linked = tmp_path / "copy.yml"
    os.link(original, linked)
    with pytest.raises(ValueError, match="regular file without links"):
        load_custom_rules(linked)
    assert original.read_text(encoding="utf-8") == _VALID


def test_match_timeout_is_reported_as_partial_local_coverage(tmp_path, monkeypatch):
    from rsa_auditor.scanners import custom_rules

    rules = load_custom_rules(_policy(tmp_path, _VALID.replace(r"\bcorp_crypto\.sign_rsa\s*\(", "(z+)+$")))
    monkeypatch.setattr(custom_rules, "_RULE_TIMEOUT_SECONDS", 0.001)
    payload = "z" * 25000 + "!\nsensitive-nonmatching-marker"
    result = scan_custom_rules(_source("src/input.py", payload), "python", rules)
    assert result.parse_failed
    assert not result.findings
    assert result.warnings == ["src/input.py: custom rule #1 timed out"]


def test_cli_uses_custom_findings_and_deduplicates_against_builtin(tmp_path):
    import json

    from rsa_auditor.scanners.orchestrator import scan_repository

    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "service.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "corp_crypto.sign_rsa(payload)\n",
        encoding="utf-8",
    )
    duplicate = """\
  - id: duplicate-rsa
    languages: [python]
    pattern: 'rsa\\.generate_private_key'
    algorithm: RSA-2048
    asset_type: algorithm
    usage_hint: key_generation
"""
    rule_file = _policy(tmp_path, _VALID + duplicate)
    rules = load_custom_rules(rule_file)
    core, _ = scan_repository(repository, custom_rules=rules)
    assert {(f.start_line, f.scanner) for f in core} == {(2, "python_ast"), (3, "custom_rules")}
    output = tmp_path / "artifacts"
    command = CliRunner().invoke(app, ["scan", str(repository), "--output-dir", str(output),
                                       "--no-llm", "--rules-file", str(rule_file)])
    assert command.exit_code == 0, command.output
    audit = json.loads((output / "audited_findings.json").read_text(encoding="utf-8"))
    assert [(finding["evidence"]["start_line"], finding["evidence"]["symbol_name"]) for finding in audit["findings"]] == [
        (2, "rsa.generate_private_key"), (3, "corp-rsa"),
    ]



def test_custom_rules_keep_literals_for_patterns_and_mask_comments(tmp_path):
    rules = load_custom_rules(_policy(
        tmp_path,
        _VALID.replace(r"\bcorp_crypto\.sign_rsa\s*\(", '"CORP_ALG"'),
    ))
    evidence = _source("src/input.py", '# "CORP_ALG"\n"""Example "CORP_ALG" selector."""\nsettings = "CORP_ALG"\n')
    result = scan_custom_rules(evidence, "python", rules)
    assert not result.parse_failed
    assert [(f.start_line, f.algorithm) for f in result.findings] == [(2, "RSA-2048"), (3, "RSA-2048")]


def test_custom_rules_report_incomplete_coverage_on_malformed_python_lexing(tmp_path):
    rules = load_custom_rules(_policy(tmp_path))
    evidence = _source("broken.py", "value = '''\ncorp_crypto.sign_rsa(payload)\n")
    result = scan_custom_rules(evidence, "python", rules)
    assert result.parse_failed
    assert not result.findings
    assert result.warnings == ["broken.py: custom rules skipped because comments could not be masked"]
