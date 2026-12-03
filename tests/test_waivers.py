"""The waiver policy annotates decisions and gates only currently valid exceptions."""

from datetime import date

import pytest
import yaml

from rsa_auditor.auditor.rules import rule_audit
from rsa_auditor.auditor.waivers import apply_waivers, is_waived, read_waivers
from rsa_auditor.cbom.cyclonedx import build_cbom
from rsa_auditor.cbom.validator import validate_cbom
from rsa_auditor.models import RawFinding, ScanSummary
from rsa_auditor.reporting.diff import compare_documents, render_diff_markdown
from rsa_auditor.reporting.markdown_report import AuditDocument, build_audit_document, render_markdown


_AS_OF = date(2026, 12, 3)
_TODAY = _AS_OF.isoformat()
_YESTERDAY = "2026-12-02"
_TOMORROW = "2026-12-04"


def _raw(path, line=1):
    return RawFinding.from_evidence(
        scanner="go_scanner", language="go", file_path=path, start_line=line, end_line=line,
        symbol_name="CurvePreferences", algorithm="ECDH-P256", asset_type="algorithm",
        curve="secp256r1", key_size=256, usage_hint="tls_curve_pinning", library="crypto/tls",
        confidence="high", is_test_path=False, code_snippet="", enclosing_context="",
    )


def _audit(*findings):
    return build_audit_document(
        list(findings), [rule_audit(finding, context="public TLS edge") for finding in findings],
        ScanSummary(target_name="fixture", files_scanned=len(findings)), mode="Deterministic",
        cbom_component_count=len(findings), redacted_count=0, warnings=[],
    )


def _policy(tmp_path, *entries):
    path = tmp_path / "waivers.yaml"
    path.write_text(yaml.safe_dump({"waivers": list(entries)}, allow_unicode=True), encoding="utf-8")
    return read_waivers(path)


def _entry(*, expires=_TODAY, reason="Migration scheduled", owner="team-platform", **selector):
    return {"reason": reason, "owner": owner, "expires": expires, **selector}


def test_waiver_annotations_do_not_change_decisions_or_omit_findings(tmp_path):
    id_match = _raw("id/handshake.go", 20)
    file_match = _raw("path/handshake.go", 17)
    expired = _raw("expired/handshake.go")
    exact_only = _raw("ID/handshake.go")
    prior = _audit(id_match, file_match, expired, exact_only)
    policy = _policy(
        tmp_path,
        _entry(finding_id=id_match.finding_id),
        _entry(file_path="path/handshake.go", algorithm="ECDH-P256", expires=_TOMORROW, reason="Pending rollout"),
        _entry(finding_id=expired.finding_id, expires=_YESTERDAY, owner="team-legacy"),
    )

    annotated = apply_waivers(prior, policy, today=_AS_OF)
    assert [is_waived(item) for item in annotated.findings] == [True, True, False, False]
    assert all(item.hndl_risk_tier == "P0" for item in annotated.findings)
    assert [item.model_dump(exclude={"waiver"}) for item in annotated.findings] == [
        item.model_dump(exclude={"waiver"}) for item in prior.findings
    ]
    assert annotated.cbom_component_count == prior.cbom_component_count
    assert prior.findings[0].waiver is None

    markdown = render_markdown(annotated)
    assert "有效 2 条 / 已过期 1 条" in markdown
    assert "> **警告：1 条发现的豁免已过期" in markdown
    assert all(value in markdown for value in ("team-legacy", "2026-12-02", "Pending rollout"))
    rerendered = AuditDocument.model_validate_json(annotated.model_dump_json(), strict=True)
    assert render_markdown(rerendered) == markdown


def test_explicit_exact_id_has_precedence_even_when_expired(tmp_path):
    finding = _raw("handshake.go")
    policy = _policy(
        tmp_path,
        _entry(file_path="handshake.go", algorithm="ECDH-P256"),
        _entry(finding_id=finding.finding_id, expires=_YESTERDAY, owner="exact-id-owner"),
    )
    entry, = apply_waivers(_audit(finding), policy, today=_AS_OF).findings
    assert not is_waived(entry)
    assert entry.waiver.owner == "exact-id-owner"


def test_policy_allows_unquoted_iso_dates_and_sanitizes_annotations(tmp_path):
    finding = _raw("handshake.go")
    path = tmp_path / "policy.yaml"
    token = "sk-synthetic-label-do-not-leak"
    path.write_text(
        f"waivers:\n"
        f"- finding_id: '{finding.finding_id}'\n"
        f"  owner: 'team\u202e <b>[click](https://waiver.invalid)</b>'\n"
        f"  reason: 'credential/example: {token}'\n"
        f"  expires: {_TODAY}\n",
        encoding="utf-8",
    )
    document = apply_waivers(_audit(finding), read_waivers(path), today=_AS_OF)
    annotation = document.findings[0].waiver
    assert annotation.active is True
    assert annotation.expires == _TODAY
    assert "\u202e" not in annotation.owner
    assert token not in document.model_dump_json() + render_markdown(document)
    output = render_markdown(document)
    assert "<b>" not in output and "https://waiver.invalid" not in output
    assert "REDACTED" in output


@pytest.mark.parametrize(
    "body, error",
    [
        ("waivers: []\nwaivers: []\n", "duplicate field"),
        ("waivers: &policy [*policy]\n", "anchors, aliases"),
        ("waivers: !!seq []\n", "explicit tags"),
        ("waivers: []\n---\nwaivers: []\n", "valid UTF-8 YAML"),
        ("waivers:\n  deeply: [[[[[[[[0]]]]]]]]", "deeply nested"),
        ("[{'unrecognized': 'opaque-unknown-value'}]\n", "unknown field"),
        ("[{reason: selected, owner: team, expires: 2026-2-02, finding_id: example}]\n", "YYYY-MM-DD"),
        ("[{reason: selected, owner: team, expires: 2026-02-30, finding_id: example}]\n", "YYYY-MM-DD"),
        ("[{reason: selected, owner: team, expires: 2026-12-03T00:00, finding_id: example}]\n", "YYYY-MM-DD"),
        ("[{reason: selected, owner: null, expires: 2026-12-03, finding_id: example}]\n", "requires owner"),
        ("[{reason: selected, owner: team, expires: 2026-12-03, algorithm: ECDH-P256}]\n", "file_path"),
        ("[{reason: selected, owner: team, expires: 2026-12-03, file_path: /abs, algorithm: RSA}]\n", "relative"),
        ("[{reason: selected, owner: team, expires: 2026-12-03, file_path: ../up, algorithm: RSA}]\n", "relative"),
        ("[{reason: selected, owner: team, expires: 2026-12-03, file_path: a/./b, algorithm: RSA}]\n", "relative"),
        ("[{reason: selected, owner: team, expires: 2026-12-03, finding_id: abc, algorithm: RSA}]\n", "one finding"),
    ],
)
def test_invalid_or_ambiguous_yaml_never_echoes_input(tmp_path, body, error):
    path = tmp_path / "policy.yaml"
    path.write_text(body, encoding="utf-8")
    with pytest.raises(ValueError, match=error) as caught:
        read_waivers(path)
    assert "opaque-unknown-value" not in str(caught.value)


def test_waiver_loader_rejects_duplicates_and_oversized_input(tmp_path):
    item = _entry(finding_id=_raw("handshake.go").finding_id)
    with pytest.raises(ValueError, match="duplicates"):
        _policy(tmp_path, item, item | {"owner": "second-team"})
    path = tmp_path / "oversized.yaml"
    path.write_text("#" * (262_145), encoding="utf-8")
    with pytest.raises(ValueError, match="size limit"):
        read_waivers(path)


def test_audit_diff_enforces_only_the_explicit_current_policy(tmp_path):
    waived = _raw("waived.go")
    expired = _raw("expired.go")
    other = _raw("other.go")
    current = _audit(waived, expired, other)
    baseline = _audit().model_dump(mode="json")
    policy = _policy(
        tmp_path, _entry(finding_id=waived.finding_id),
        _entry(file_path="expired.go", algorithm="ECDH-P256", expires=_YESTERDAY),
    )
    malicious_metadata = apply_waivers(
        current, _policy(tmp_path, _entry(finding_id=other.finding_id)), today=_AS_OF,
    ).model_dump(mode="json")

    # Without an external policy, embedded annotations never suppress current gating.
    no_policy = compare_documents(baseline, malicious_metadata, today=_AS_OF)
    assert [item["location"] for item in no_policy["regressions"]] == ["expired.go", "other.go", "waived.go"]

    result = compare_documents(baseline, malicious_metadata, waivers=policy, today=_AS_OF)
    assert [item["location"] for item in result["regressions"]] == ["expired.go", "other.go"]
    assert len(result["added"]) == 3
    assert result["waivers"] == {"active": 1, "expired": 1}
    assert "警告" in render_diff_markdown(result) and "豁免已过期" in render_diff_markdown(result)


def test_cbom_diff_waives_a_generated_occurrence_by_id_and_an_old_one_by_tuple(tmp_path):
    active = _raw("active.go")
    older = _raw("older.go", 12)
    unrelated = _raw("unrelated.go", 5)
    policy = _policy(
        tmp_path, _entry(finding_id=active.finding_id),
        _entry(file_path="older.go", algorithm="ECDH-P256", owner="team-legacy"),
        _entry(finding_id=older.finding_id, expires=_YESTERDAY),
    )
    before = build_cbom([], target_name="old")
    fresh = build_cbom([active, older, unrelated], target_name="new")
    assert validate_cbom(fresh) == []
    fresh_result = compare_documents(before, fresh, waivers=policy, today=_AS_OF)
    assert [item["location"] for item in fresh_result["regressions"]] == ["older.go", "unrelated.go"]
    assert fresh_result["waivers"] == {"active": 1, "expired": 1}
    assert len(fresh_result["added"]) == 3

    for component in fresh["components"]:
        component.pop("properties", None)
    older_result = compare_documents(before, fresh, waivers=policy, today=_AS_OF)
    assert [item["location"] for item in older_result["regressions"]] == ["active.go", "unrelated.go"]
    assert older_result["waivers"] == {"active": 1, "expired": 0}

