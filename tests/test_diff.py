"""Offline snapshot comparison and regression semantics."""

import json
from uuid import uuid4

import pytest

from rsa_auditor.reporting.diff import compare_documents, render_diff_markdown


def _asset(name, *locations, quantum_level=None, primitive=None, asset_type="algorithm"):
    properties = {"assetType": asset_type}
    if quantum_level is not None:
        properties["algorithmProperties"] = {"nistQuantumSecurityLevel": quantum_level}
    if primitive is not None:
        properties.setdefault("algorithmProperties", {})["primitive"] = primitive
    component = {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto:{uuid4()}",
        "name": name,
        "cryptoProperties": properties,
    }
    if locations:
        component["evidence"] = {"occurrences": [
            {"location": location, "line": line, "symbol": symbol}
            for location, line, symbol in locations
        ]}
    return component


def _cbom(*assets):
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": uuid4().urn,
            "version": 1, "components": list(assets)}


def _audit_finding(
    name, location, priority, *, decision="AddCryptoAgility", role="digital_signature", **overrides,
):
    return {
        "finding_id": uuid4().hex,
        "is_production_code": True,
        "is_false_positive": False,
        "crypto_role": role,
        "protocol_boundary": "internal_service",
        "hndl_risk_tier": priority,
        "recommended_action": decision,
        "rationale": "password = 'fixture-secret-rationale'",
        "migration_notes": "Only evidence and decisions should appear in a diff",
        "references": [],
        "evidence": {
            "file_path": location, "start_line": 21, "end_line": 22, "scanner": "python_ast",
            "language": "python", "symbol_name": "key.sign", "asset_type": "algorithm",
            "algorithm": name, "usage_hint": "signature", "confidence": "high",
        },
        **overrides,
    }


def _audit(*findings):
    return {
        "mode": "Deterministic", "summary": {"target_name": "test", "files_scanned": 1},
        "cbom_component_count": 5, "redacted_count": 0, "findings": list(findings),
    }


def test_cbom_tracks_stable_locations_and_net_changes():
    rsa = ("src/sign.py", 12, "key.sign")
    new_location = ("src/other.py", 30, "other.sign")
    old_ecdh = ("src/service.py", 44, "key.exchange")
    new_hybrid = ("src/service.py", 45, "key.exchange")
    baseline = _cbom(_asset("RSA-2048", rsa, quantum_level=0), _asset("ECDH-P256", old_ecdh, quantum_level=0))
    current = _cbom(
        _asset("RSA-2048", rsa, new_location, quantum_level=0),
        _asset("RSA-2048", rsa),  # An alternate declaration of an existing occurrence is not another asset.
        _asset("X25519MLKEM768", new_hybrid),
        _asset("X25519", ("src/no_level.py", 2, "exchange")),
        _asset("kyber-Draft", ("src/draft.py", 7, "demo")),
    )

    result = compare_documents(baseline, current)
    assert result["kind"] == "cbom"
    assert [(item["name"], item["location"]) for item in result["persisting"]] == [("RSA-2048", "src/sign.py")]
    assert [item["name"] for item in result["resolved"]] == ["ECDH-P256"]
    assert len(result["added"]) == 4
    assert [(item["name"], item["location"], item["line"]) for item in result["regressions"]] == [
        ("RSA-2048", "src/other.py", 30),
    ]
    assert result["summary"]["baseline"]["classical_assets"] == 2
    assert result["summary"]["delta"]["classical_assets"] == -1
    assert result["summary"]["delta"]["classical_occurrences"] == 0
    assert result["summary"]["delta"]["pqc_or_hybrid_assets"] == 1
    assert result["summary"]["delta"]["pqc_or_hybrid_occurrences"] == 1
    assert result["changed"] == []
    assert "经典算法位置（等级 0） | 2 | 2 | +0 |" in render_diff_markdown(result)


def test_cbom_detects_new_unlocated_assets_within_nested_components():
    ec = _asset("EC-P384", quantum_level=0)
    plus = _cbom({"type": "application", "name": "package", "components": [ec]})
    result = compare_documents(_cbom(), plus)
    assert result["added"] == result["regressions"]
    assert result["added"][0]["location"] is None
    assert "位置未知" in render_diff_markdown(result)


def test_cbom_counts_all_level_zero_assets_and_gates_only_public_key_evidence():
    result = compare_documents(_cbom(), _cbom(
        _asset("MD5", quantum_level=0, primitive="hash"),
        _asset("Vendor agreement", quantum_level=0, primitive="key-agree"),
    ))
    assert result["summary"]["delta"]["classical_assets"] == 2
    assert [item["name"] for item in result["regressions"]] == ["Vendor agreement"]


def test_audit_distinguishes_changed_decisions_and_gates_only_new_classical_high_risk():
    before = _audit(
        _audit_finding("RSA-2048", "signer.py", "P2"),
        _audit_finding("ECDH-P256", "stay.py", "P1"),
        _audit_finding("RSA-2048", "removed.py", "P0"),
    )
    after = _audit(
        _audit_finding("RSA-2048", "signer.py", "P0", decision="ProtocolLockedManualReview"),
        _audit_finding("ECDH-P256", "stay.py", "P1"),
        _audit_finding("PSS", "new.py", "P1"),
        _audit_finding("OAEP", "unclear.py", "P1", role="unknown"),
        _audit_finding("X25519MLKEM768", "hybrid.py", "P0", role="key_exchange"),
        _audit_finding("X25519", "medium.py", "P2", role="key_exchange"),
        _audit_finding("RSA-2048", "new-fp.py", "P0", is_false_positive=True),
        _audit_finding("RSA-2048", "tests/sample.py", "P0", protocol_boundary="test_or_mock",
                       decision="IgnoreTestOrMock", is_production_code=False),
    )

    result = compare_documents(before, after)
    assert result["kind"] == "audit"
    assert [item["location"] for item in result["persisting"]] == ["stay.py"]
    assert [item["location"] for item in result["resolved"]] == ["removed.py"]
    assert len(result["added"]) == 6
    assert [item["location"] for item in result["regressions"]] == ["new.py"]
    changed, = result["changed"]
    assert changed["location"] == "signer.py"
    assert changed["before"] == {"priority": "P2", "action": "AddCryptoAgility"}
    assert changed["after"] == {"priority": "P0", "action": "ProtocolLockedManualReview"}
    assert result["summary"]["delta"] == {"findings": 5, "P0": 3, "P1": 2, "P2": 0, "P3": 0}
    markdown = render_diff_markdown(result)
    assert "P2 / AddCryptoAgility → P0 / ProtocolLockedManualReview" in markdown
    assert "fixture-secret-rationale" not in markdown + json.dumps(result)


def test_diff_redacts_imported_evidence_and_escapes_markup():
    secret = "sk-dontExposeThisTestToken"
    input_doc = _cbom(_asset("RSA-2048", (f"src/{secret}.py", 2, "<b>source</b>"), quantum_level=0))

    result = compare_documents(_cbom(), input_doc)
    text = render_diff_markdown(result)
    assert secret not in json.dumps(result) + text
    assert "<b>" not in text
    assert "REDACTED_SECRET" in json.dumps(result)


def test_diff_rejects_mixed_and_invalid_snapshots():
    with pytest.raises(ValueError, match="same document type"):
        compare_documents(_cbom(), _audit())

    malformed_bom = _cbom()
    malformed_bom["specVersion"] = "1.7"
    with pytest.raises(ValueError, match=r"current: /specVersion"):
        compare_documents(_cbom(), malformed_bom)

    malformed_audit = _audit(_audit_finding("RSA", "example.py", "P2"))
    malformed_audit["findings"][0]["evidence"]["start_line"] = "21"
    with pytest.raises(ValueError, match=r"baseline: invalid audit document at findings/0/evidence/start_line"):
        compare_documents(malformed_audit, _audit())
