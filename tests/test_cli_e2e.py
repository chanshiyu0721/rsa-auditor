import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from rsa_auditor.cli import app

runner = CliRunner()


def file_snapshot(directory: Path) -> dict[str, str]:
    return {
        path.relative_to(directory).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in directory.rglob("*")
        if path.is_file()
    }


@pytest.mark.parametrize("mode_flag", [(), ("--no-llm",)], ids=["default", "explicit-offline"])
def test_installed_cli_offline_and_read_only(scan_target, tmp_path, mode_flag):
    """Any Python socket attempt is blocked and recorded, including a swallowed failure."""
    guard = tmp_path / "python_guard"
    guard.mkdir()
    marker = guard / "network-used"
    (guard / "sitecustomize.py").write_text(
        "import sys\nfrom pathlib import Path\n"
        "def guard(event, args):\n"
        "    if event.startswith('socket.'):\n"
        "        Path(__file__).with_name('network-used').write_text(event)\n"
        "        raise RuntimeError('network disabled for offline CLI acceptance')\n"
        "sys.addaudithook(guard)\n",
        encoding="utf-8",
    )
    output = tmp_path / "reports"
    before = file_snapshot(scan_target)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(guard) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUTF8"] = "1"
    env["OPENAI_API_KEY"] = "placeholder-test-token"
    completed = subprocess.run(
        [sys.executable, "-m", "rsa_auditor.cli", "scan", str(scan_target), "--output-dir",
         str(output), *mode_flag],
        env=env, capture_output=True, text=True, encoding="utf-8", timeout=90,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert not marker.exists(), marker.read_text() if marker.exists() else ""
    assert file_snapshot(scan_target) == before
    assert {file.name for file in output.iterdir()} == {
        "cbom.json", "audited_findings.json", "audit_report.md",
    }
    wallet_source = scan_target / "py_service" / "wallet_secp256k1.py"
    fake_secret = re.search(r"0x[0-9a-f]{64}", wallet_source.read_text(encoding="utf-8"))
    assert fake_secret is not None
    for artifact in output.iterdir():
        assert fake_secret.group() not in artifact.read_text(encoding="utf-8"), artifact.name

    valid = runner.invoke(app, ["validate-cbom", str(output / "cbom.json")])
    assert valid.exit_code == 0, valid.output
    bom = json.loads((output / "cbom.json").read_text(encoding="utf-8"))
    assert bom["specVersion"] == "1.6"
    assert {"RSA-2048", "ECDSA-secp256k1", "ECDH-P256"} <= {
        item["name"] for item in bom["components"]
    }
    assert any(item["cryptoProperties"]["assetType"] == "certificate" for item in bom["components"])

    audit = json.loads((output / "audited_findings.json").read_text(encoding="utf-8"))
    assert audit["mode"] == "Deterministic"
    assert audit["redacted_count"] > 0
    assert all("code_snippet" not in finding["evidence"] for finding in audit["findings"])
    findings = audit["findings"]
    assert any(item["evidence"]["algorithm"] == "ECDSA-secp256k1"
               and item["recommended_action"] == "ProtocolLockedManualReview" for item in findings)
    for filename in ("tls_server.go", "nginx.conf"):
        assert any(item["evidence"]["file_path"].endswith(filename)
                   and item["hndl_risk_tier"] == "P0"
                   and item["recommended_action"] == "RemovePinning" for item in findings), filename
    assert any(item["evidence"]["algorithm"] == "RSA-1024"
               and item["hndl_risk_tier"] == "P3"
               and item["recommended_action"] == "IgnoreTestOrMock" for item in findings)
    assert any(item["evidence"]["file_path"].endswith("server_rsa2048.crt")
               and item["crypto_role"] == "certificate"
               and item["hndl_risk_tier"] == "P1" for item in findings)

    report = output / "audit_report.md"
    rerendered = tmp_path / "rerendered.md"
    rendered = runner.invoke(app, [
        "report", str(output / "audited_findings.json"), "--output", str(rerendered),
    ])
    assert rendered.exit_code == 0, rendered.output
    assert rerendered.read_bytes() == report.read_bytes()
    report_text = report.read_text(encoding="utf-8")
    for marker_text in ("RemovePinning", "ProtocolLockedManualReview", "人工核对", "待人工核查"):
        assert marker_text in report_text
    assert "https://go.dev/doc/go1.24#crypto/tls" in report_text
    assert "https://csrc.nist.gov/pubs/ir/8547/final" in report_text


def test_fail_on_gate_writes_outputs_and_output_boundary(scan_target, tmp_path):
    before = file_snapshot(scan_target)
    inside = scan_target / "results"
    forbidden = runner.invoke(app, ["scan", str(scan_target), "--output-dir", str(inside)])
    assert forbidden.exit_code == 1
    assert "outside" in forbidden.output
    assert not inside.exists()

    output = tmp_path / "gated"
    gated = runner.invoke(app, [
        "scan", str(scan_target), "--output-dir", str(output), "--no-llm", "--fail-on", "P0",
    ])
    assert gated.exit_code == 2, gated.output
    assert (output / "audit_report.md").is_file()
    assert file_snapshot(scan_target) == before


def test_cli_rejects_mutually_exclusive_modes(tmp_path):
    output = tmp_path / "output"
    result = runner.invoke(app, [
        "scan", str(tmp_path), "--output-dir", str(output), "--llm", "--no-llm",
    ])
    assert result.exit_code == 1
    assert "mutually exclusive" in result.output
    assert not output.exists()


def test_validate_cbom_reports_schema_error(tmp_path):
    payload = tmp_path / "bad.json"
    payload.write_text('{"bomFormat":"invented","specVersion":"1.6","version":1}', encoding="utf-8")
    result = runner.invoke(app, ["validate-cbom", str(payload)])
    assert result.exit_code == 1
    assert "bomFormat" in result.output


def test_output_files_do_not_write_through_hardlinks(scan_target, tmp_path):
    source = scan_target / "py_service" / "auth_rsa.py"
    before = source.read_bytes()
    output = tmp_path / "linked_output"
    output.mkdir()
    os.link(source, output / "audit_report.md")
    result = runner.invoke(app, ["scan", str(scan_target), "--output-dir", str(output), "--no-llm"])
    assert result.exit_code == 0, result.output
    assert source.read_bytes() == before
    assert (output / "audit_report.md").read_bytes() != before


def test_exclude_glob_removes_matching_assets(scan_target, tmp_path):
    output = tmp_path / "filtered"
    result = runner.invoke(app, [
        "scan", str(scan_target), "--output-dir", str(output), "--exclude", "py_service/**",
    ])
    assert result.exit_code == 0, result.output
    findings = json.loads((output / "audited_findings.json").read_text(encoding="utf-8"))["findings"]
    assert not any(item["evidence"]["file_path"].startswith("py_service/") for item in findings)
    assert any(item["evidence"]["file_path"].endswith("tls_server.go") for item in findings)


@pytest.mark.parametrize("filename, kind", [("cbom.json", "cbom"), ("audited_findings.json", "audit")])
def test_diff_compares_scan_outputs_and_writes_before_gating(scan_target, tmp_path, filename, kind):
    empty_target = tmp_path / "empty"
    empty_target.mkdir()
    baseline_dir, current_dir = tmp_path / "old-scan", tmp_path / "new-scan"
    for target, reports in ((empty_target, baseline_dir), (scan_target, current_dir)):
        scan = runner.invoke(app, ["scan", str(target), "--output-dir", str(reports), "--no-llm"])
        assert scan.exit_code == 0, scan.output
    baseline, current = baseline_dir / filename, current_dir / filename
    baseline_before, current_before = baseline.read_bytes(), current.read_bytes()
    markdown, machine = tmp_path / "diff.md", tmp_path / "diff.json"

    gated = runner.invoke(app, [
        "diff", str(baseline), str(current), "--output", str(markdown),
        "--json-output", str(machine), "--fail-on-regression",
    ])
    assert gated.exit_code == 2, gated.output
    result = json.loads(machine.read_text(encoding="utf-8"))
    assert result["kind"] == kind
    assert result["regressions"]
    assert "命中回归规则" in markdown.read_text(encoding="utf-8")
    assert baseline.read_bytes() == baseline_before
    assert current.read_bytes() == current_before

    ungated = runner.invoke(app, ["diff", str(baseline), str(current)])
    assert ungated.exit_code == 0, ungated.output
    assert "# 密码学资产变化报告" in ungated.output
    no_regression = runner.invoke(app, ["diff", str(current), str(current), "--fail-on-regression"])
    assert no_regression.exit_code == 0, no_regression.output


def test_diff_rejects_malformed_json_without_output(tmp_path):
    baseline = tmp_path / "baseline.json"
    current = tmp_path / "current.json"
    destination = tmp_path / "not-created" / "diff.md"
    baseline.write_text(
        '{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000000"}',
        encoding="utf-8",
    )
    current.write_text('{"findings":[],"findings":[]}', encoding="utf-8")
    diff = runner.invoke(app, ["diff", str(baseline), str(current), "--output", str(destination)])
    assert diff.exit_code == 1
    assert "duplicate JSON object member" in diff.output
    assert not destination.parent.exists()


def test_diff_outputs_refuse_input_aliases_and_output_hardlinks(tmp_path):
    baseline, current = tmp_path / "baseline.json", tmp_path / "current.json"
    sample = (
        '{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000000"}'
    )
    baseline.write_text(sample, encoding="utf-8")
    current.write_text(sample, encoding="utf-8")
    sample_bytes = baseline.read_bytes()

    input_hardlink = tmp_path / "input-link.md"
    os.link(baseline, input_hardlink)
    output_markdown, output_json = tmp_path / "existing.md", tmp_path / "existing.json"
    output_markdown.write_text("keep existing file", encoding="utf-8")
    os.link(output_markdown, output_json)
    wanted = output_markdown.read_bytes()
    for options in (
        ["--json-output", str(current)],
        ["--output", str(input_hardlink)],
        ["--output", str(output_markdown), "--json-output", str(output_json)],
    ):
        outcome = runner.invoke(app, ["diff", str(baseline), str(current), *options])
        assert outcome.exit_code == 1
        assert "separate from inputs and each other" in outcome.output

    assert baseline.read_bytes() == current.read_bytes() == input_hardlink.read_bytes() == sample_bytes
    assert output_markdown.read_bytes() == output_json.read_bytes() == wanted


def test_scan_report_rerender_preserves_raw_version_constraints(scan_target, tmp_path):
    (scan_target / "requirements-constraints.txt").write_text(
        "cryptography>=3.3\ncoincurve>=21.0.0\n", encoding="utf-8",
    )
    output = tmp_path / "reports"
    scan = runner.invoke(app, ["scan", str(scan_target), "--output-dir", str(output), "--no-llm"])
    assert scan.exit_code == 0, scan.output

    markdown = output / "audit_report.md"
    source = markdown.read_text(encoding="utf-8")
    assert "| cryptography | >=3.3 |" in source
    assert "| coincurve | >=21.0.0 |" in source
    assert "&gt;=3.3" not in source
    assert "&gt;=21.0.0" not in source

    rerendered = tmp_path / "rerendered.md"
    report = runner.invoke(app, [
        "report", str(output / "audited_findings.json"), "--output", str(rerendered),
    ])
    assert report.exit_code == 0, report.output
    assert markdown.read_bytes() == rerendered.read_bytes()


def test_report_rerender_defangs_markup_and_keeps_only_packaged_citations(scan_target, tmp_path):
    from markdown_it import MarkdownIt

    output = tmp_path / "reports"
    scan = runner.invoke(app, ["scan", str(scan_target), "--output-dir", str(output), "--no-llm"])
    assert scan.exit_code == 0, scan.output

    payload = json.loads((output / "audited_findings.json").read_text(encoding="utf-8"))
    allowed_links = {ref["url"] for item in payload["findings"] for ref in item["references"]}
    assert "https://csrc.nist.gov/pubs/ir/8547/final" in allowed_links
    finding = next(item for item in payload["findings"] if item["references"])
    official = finding["references"][0]

    punctuation = (
        '>=3.3 | <<img src=x onerror=alert(1)>> &lt;script&gt; &gt;=4.4 '
        '[forged](https://audit-forged.invalid) `pretend-code` '
        'www.audit-forged.invalid reader@audit-forged.invalid \u202e \x1b[7m\n'
        '## injected heading'
    )
    payload["summary"]["dependencies"][0]["version"] = punctuation
    finding["evidence"]["library_version"] = punctuation
    finding["evidence"]["file_path"] = "local/[file](javascript:alert(1))|name.py"
    finding["evidence"]["symbol_name"] = "call_`symbol`"
    finding["references"].extend([
        official | {"title": "Forged provider label"},
        official | {"url": "https://audit-forged.invalid/source"},
        official | {"url": "https://csrc.nist.gov/pubs/ir/8547/final?forged=1"},
        official | {"url": "javascript:alert(1)"},
    ])

    imported = tmp_path / "reviewed-input.json"
    imported.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    markdown = tmp_path / "review.md"
    report = runner.invoke(app, ["report", str(imported), "--output", str(markdown)])
    assert report.exit_code == 0, report.output

    source = markdown.read_text(encoding="utf-8")
    assert source.count(">=3.3") == 2
    assert "&amp;lt;script&amp;gt;" in source and "&amp;gt;=4.4" in source
    assert "\u202e" not in source and "\x1b" not in source
    assert "Forged provider label" not in source
    assert "forged=1" not in source
    assert "https://audit-forged.invalid" not in source

    rendered = MarkdownIt("commonmark", {"html": True}).enable("table").render(source)
    assert '<img ' not in rendered and '<script>' not in rendered
    assert '<h2>injected heading</h2>' not in rendered
    assert '<code>pretend-code</code>' not in rendered and '<code>symbol</code>' not in rendered
    assert "https[:]//audit-forged.invalid" in rendered
    assert "www[.]audit-forged.invalid" in rendered
    assert "reader[@]audit-forged.invalid" in rendered
    assert set(re.findall(r'href="([^"]+)"', rendered)) == allowed_links


def test_scan_sarif_and_waiver_policy_keep_inventory_and_control_gate(scan_target, tmp_path):
    baseline_dir = tmp_path / "baseline"
    scan_args = ["scan", str(scan_target), "--no-llm", "--fail-on", "P0", "--output-dir"]
    unwaived = runner.invoke(app, [*scan_args, str(baseline_dir)])
    assert unwaived.exit_code == 2, unwaived.output

    baseline = json.loads((baseline_dir / "audited_findings.json").read_text(encoding="utf-8"))
    p0 = [finding for finding in baseline["findings"] if finding["hndl_risk_tier"] == "P0"]
    assert len(p0) >= 2
    selectors = [{"finding_id": p0[0]["finding_id"]}] + [
        {"file_path": item["evidence"]["file_path"], "algorithm": item["evidence"]["algorithm"]}
        for item in p0[1:]
    ]
    policy = scan_target / "[approved].yaml"

    def write_policy(expires):
        entries = [
            {**selector, "owner": "Platform team", "reason": "Reviewed transition", "expires": expires}
            for selector in selectors
        ]
        policy.write_text(json.dumps({"waivers": entries}), encoding="utf-8")

    write_policy("2099-12-31")
    before = file_snapshot(scan_target)
    active_dir = tmp_path / "with-waivers"
    active = runner.invoke(app, [*scan_args, str(active_dir), "--sarif", "--waivers", str(policy)])
    assert active.exit_code == 0, active.output
    assert file_snapshot(scan_target) == before
    audited = json.loads((active_dir / "audited_findings.json").read_text(encoding="utf-8"))
    p0_ids = {item["finding_id"] for item in p0}
    assert {item["finding_id"] for item in audited["findings"]} == {item["finding_id"] for item in baseline["findings"]}
    assert {item["finding_id"] for item in audited["findings"] if (item.get("waiver") or {}).get("active")} == p0_ids
    assert audited["summary"]["files_scanned"] == baseline["summary"]["files_scanned"]
    assert json.loads((active_dir / "cbom.json").read_text(encoding="utf-8"))["components"] == (
        json.loads((baseline_dir / "cbom.json").read_text(encoding="utf-8"))["components"]
    )
    checked = runner.invoke(app, ["validate-cbom", str(active_dir / "cbom.json")])
    assert checked.exit_code == 0, checked.output
    sarif = json.loads((active_dir / "results.sarif").read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]
    report = active_dir / "audit_report.md"
    assert "Platform team" in report.read_text(encoding="utf-8")
    rerendered = tmp_path / "with-waivers.md"
    replay = runner.invoke(app, ["report", str(active_dir / "audited_findings.json"), "--output", str(rerendered)])
    assert replay.exit_code == 0, replay.output
    assert rerendered.read_bytes() == report.read_bytes()

    write_policy("2000-01-01")
    expired_dir = tmp_path / "expired"
    expired = runner.invoke(app, [*scan_args, str(expired_dir), "--waivers", str(policy)])
    assert expired.exit_code == 2, expired.output
    assert "豁免已过期" in (expired_dir / "audit_report.md").read_text(encoding="utf-8")


def test_waiver_policy_is_protected_from_cli_output_aliases(scan_target, tmp_path):
    output = tmp_path / "reports"
    output.mkdir()
    policy = output / "results.sarif"
    policy.write_text("waivers: []\n", encoding="utf-8")
    scan = runner.invoke(app, ["scan", str(scan_target), "--output-dir", str(output), "--sarif", "--waivers", str(policy)])
    assert scan.exit_code == 1, scan.output
    assert "waiver file must be separate" in scan.output
    assert policy.read_text(encoding="utf-8") == "waivers: []\n"

    snapshot = tmp_path / "before.json"
    snapshot.write_text("{}", encoding="utf-8")
    compared = runner.invoke(app, ["diff", str(snapshot), str(snapshot), "--output", str(policy), "--waivers", str(policy)])
    assert compared.exit_code == 1, compared.output
    assert "separate from inputs" in compared.output
    assert policy.read_text(encoding="utf-8") == "waivers: []\n"
