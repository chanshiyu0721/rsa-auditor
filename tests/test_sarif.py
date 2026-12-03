import json

import pytest

from rsa_auditor.models import ScanSummary
from rsa_auditor.reporting.markdown_report import AuditDocument, ReportFinding
from rsa_auditor.reporting.sarif import build_sarif


def _finding(
    name="RSA-2048", *, location="src/signer.py", priority="P1", role="digital_signature",
    action="AddCryptoAgility", boundary="internal_service", start=13, end=17, **overrides,
) -> ReportFinding:
    return ReportFinding.model_validate({
        "finding_id": name,
        "is_production_code": boundary != "test_or_mock",
        "is_false_positive": False,
        "crypto_role": role,
        "protocol_boundary": boundary,
        "hndl_risk_tier": priority,
        "recommended_action": action,
        "rationale": "untrusted model rationale with source fragments",
        "migration_notes": "untrusted model migration notes",
        "references": [{
            "title": "Untrusted provider-supplied reference",
            "url": "https://example.invalid/provider-reference", "source_version": "2",
        }],
        "evidence": {
            "file_path": location, "start_line": start, "end_line": end, "scanner": "python_ast",
            "language": "python", "symbol_name": "possible source snippet marker",
            "asset_type": "algorithm", "algorithm": name, "usage_hint": "signature",
            "confidence": "high",
        },
        **overrides,
    })


def _document(*findings: ReportFinding) -> AuditDocument:
    return AuditDocument(
        mode="Deterministic",
        summary=ScanSummary(target_name="sk-private-project-name", files_scanned=1),
        cbom_component_count=0, redacted_count=0,
        warnings=["opaque scan warning"], findings=list(findings),
    )


@pytest.mark.parametrize(
    "finding, rule_id, level",
    [
        (_finding("ECDH-P256", priority="P0", role="key_exchange", action="RemovePinning"), "PQC-P0-KEY-EXCHANGE", "error"),
        (_finding(), "PQC-P1-CLASSICAL-CRYPTO", "error"),
        (_finding("ECDSA-secp256k1", priority="P2", action="ProtocolLockedManualReview"),
         "PQC-PROTOCOL-LOCKED-SECP256K1", "warning"),
        (_finding("X25519MLKEM768", priority="P2", role="key_exchange"), "PQC-HYBRID-VERIFY", "warning"),
        (_finding(priority="P3"), "PQC-INFORMATIONAL", "note"),
    ],
)
def test_sarif_rules_levels_and_locations(finding, rule_id, level):
    log = build_sarif(_document(finding))
    assert log["version"] == "2.1.0"
    assert log["$schema"].endswith("/sarif-schema-2.1.0.json")
    run, = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "rsa-auditor"
    assert len({rule["id"] for rule in driver["rules"]}) == len(driver["rules"])
    result, = run["results"]
    assert result["ruleId"] == rule_id and result["level"] == level
    rule = driver["rules"][result["ruleIndex"]]
    assert rule["id"] == rule_id
    assert rule["shortDescription"]["text"] and rule["fullDescription"]["text"]
    assert result["locations"] == [{
        "physicalLocation": {
            "artifactLocation": {"uri": "src/signer.py"},
            "region": {"startLine": 13, "endLine": 17},
        },
    }]
    assert result["message"]["text"]
    assert "suppressions" not in result


def test_sarif_skips_ignored_test_and_false_positives_by_default():
    ignored = _finding(location="tests/legacy.py", priority="P3", action="IgnoreTestOrMock", boundary="test_or_mock")
    mock = _finding(location="tests/mock.py", boundary="test_or_mock")
    false_positive = _finding(location="other.py", priority="P0", is_false_positive=True)
    document = _document(ignored, mock, false_positive)
    assert build_sarif(document)["runs"][0]["results"] == []

    suppressed = build_sarif(document, include_suppressed=True)["runs"][0]["results"]
    assert len(suppressed) == 3
    assert all(item["level"] == "note" for item in suppressed)
    assert all(item["suppressions"][0]["kind"] == "external" for item in suppressed)
    assert all(item["suppressions"][0]["status"] == "accepted" for item in suppressed)


def test_sarif_waiver_marks_an_active_finding_without_copying_waiver_text():
    waiver = {"reason": "private approval notes", "owner": "private owner", "expires": "2031-01-01"}
    first = _finding(location="src/active.py", waiver=waiver | {"active": True})
    second = _finding(location="src/expired.py", waiver=waiver | {"active": False})
    log = build_sarif(_document(second, first))
    active, expired = log["runs"][0]["results"]
    assert active["level"] == "error"
    assert active["suppressions"][0]["kind"] == "external"
    assert expired.get("suppressions") is None
    serialized = json.dumps(log)
    assert "private approval notes" not in serialized
    assert "private owner" not in serialized


def test_sarif_encodes_relative_paths_and_exports_only_sanitized_evidence():
    secret = "sk-dontExposeThisFixtureSecret"
    a = _finding(f"RSA-2048 {secret}", location="src\\签名 file #2.py")
    b = _finding(location=f"src/{secret}.py")
    log = build_sarif(_document(a, b))
    assert log == build_sarif(_document(b, a))
    contents = json.dumps(log)
    for withheld in (
        secret, "sk-private-project-name", "possible source snippet marker",
        "untrusted model", "example.invalid", "opaque scan warning",
    ):
        assert withheld not in contents
    assert "REDACTED_SECRET" in contents
    uris = {result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for result in log["runs"][0]["results"]}
    assert uris == {"src/%E7%AD%BE%E5%90%8D%20file%20%232.py", "src/%5BREDACTED_SECRET%5D.py"}


@pytest.mark.parametrize("location", [
    "../escape.py", "/absolute.py", "C:\\secrets.py", "C:relative-drive.py",
    "\\\\server\\share\\code.py", "src\\..\\escape.py", "file:///src.py",
    "https://example.invalid/source", "src/./code.py", "src//code.py", "src/\ncode.py",
])
def test_sarif_rejects_unsafe_locations(location):
    with pytest.raises(ValueError, match="safe repository-relative"):
        build_sarif(_document(_finding(location=location)))


def test_sarif_rejects_inverted_line_ranges():
    with pytest.raises(ValueError, match="ends before its starting line"):
        build_sarif(_document(_finding(start=17, end=13)))
