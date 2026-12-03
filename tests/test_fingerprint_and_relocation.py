import json
from datetime import date
from types import SimpleNamespace

import pytest

from rsa_auditor.auditor.gpt_auditor import audit_findings
from rsa_auditor.auditor.waivers import apply_waivers, is_waived, read_waivers
from rsa_auditor.cbom.cyclonedx import build_cbom, occurrence_fingerprint_property
from rsa_auditor.cbom.validator import validate_cbom
from rsa_auditor.config import Settings
from rsa_auditor.fingerprints import assign_fingerprints, statement_feature
from rsa_auditor.reporting.diff import compare_documents, render_diff_markdown
from rsa_auditor.reporting.markdown_report import build_audit_document, render_markdown
from rsa_auditor.reporting.sarif import build_sarif
from rsa_auditor.scanners import semgrep_adapter
from rsa_auditor.scanners.base import Source
from rsa_auditor.scanners.orchestrator import scan_repository


_IMPORT = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
_GENERATION = "rsa.generate_private_key(public_exponent=65537, key_size=2048)"
_TODAY = date(2026, 12, 3)


def _scan(root, source):
    file = root / "app" / "keys.py"
    file.parent.mkdir(parents=True)
    file.write_text(source, encoding="utf-8")
    raw, summary = scan_repository(root)
    audit = audit_findings(raw, Settings())
    cbom = build_cbom(raw, target_name=summary.target_name)
    assert not validate_cbom(cbom)
    document = build_audit_document(
        raw, audit.findings, summary, mode=audit.mode,
        cbom_component_count=len(cbom["components"]), redacted_count=audit.redacted_count,
        warnings=audit.warnings,
    )
    return raw, cbom, document


@pytest.fixture
def moved_rsa(tmp_path):
    before = _scan(tmp_path / "before", _IMPORT + _GENERATION + " # old note\n")
    after = _scan(tmp_path / "after", _IMPORT + "\n# New header\n\n" +
                  _GENERATION.replace("key_size=2048", "key_size = 2048") + " # new note\n")
    return before, after


def test_same_statement_keeps_fingerprint_and_updates_legacy_line_id(moved_rsa):
    (old, _, _), (new, cbom, document) = moved_rsa
    prior, = old
    current, = new
    assert prior.start_line == 2 and current.start_line == 5
    assert prior.finding_id != current.finding_id
    assert current.fingerprint is not None and len(current.fingerprint) == 16
    assert prior.fingerprint == current.fingerprint

    evidence = document.findings[0].evidence
    assert evidence.fingerprint == current.fingerprint
    assert current.fingerprint in render_markdown(document)
    asset, = cbom["components"]
    fingerprint_key = occurrence_fingerprint_property(current.file_path, current.start_line, current.symbol_name)
    assert {"name": fingerprint_key, "value": current.fingerprint} in asset["properties"]
    result, = build_sarif(document)["runs"][0]["results"]
    assert current.fingerprint in result["partialFingerprints"].values()


@pytest.mark.parametrize("kind", ["cbom", "audit"])
def test_diff_relocation_is_retained_without_regression(moved_rsa, kind):
    (_, old_cbom, old_doc), (_, new_cbom, new_doc) = moved_rsa
    if kind == "audit":
        old, new = old_doc.model_dump(mode="json"), new_doc.model_dump(mode="json")
        old["findings"][0]["hndl_risk_tier"] = "P1"
        new["findings"][0]["hndl_risk_tier"] = "P0"
        new["findings"][0]["recommended_action"] = "RemovePinning"
    else:
        old, new = old_cbom, new_cbom
    delta = compare_documents(old, new)
    assert delta["added"] == delta["resolved"] == delta["regressions"] == []
    relocation, = delta["relocated"]
    assert relocation["relocation"]["before"]["line"] == 2
    assert relocation["relocation"]["after"]["line"] == 5
    assert "位置迁移" in render_diff_markdown(delta)
    if kind == "audit":
        changed, = delta["changed"]
        assert changed["before"]["priority"] == "P1"
        assert changed["after"] == {"priority": "P0", "action": "RemovePinning"}
        assert delta["persisting"] == []
    else:
        assert delta["persisting"] == [relocation]


def test_new_source_statement_at_same_line_is_not_an_identity_fallback(tmp_path):
    _, old, _ = _scan(tmp_path / "before", _IMPORT + _GENERATION + "\n")
    _, new, _ = _scan(tmp_path / "after", _IMPORT + _GENERATION.replace(
        "key_size=2048", "key_size=2048, backend=default_backend",
    ) + "\n")
    delta = compare_documents(old, new)
    assert delta["relocated"] == delta["persisting"] == []
    assert len(delta["added"]) == len(delta["resolved"]) == 1
    assert delta["added"] == delta["regressions"]


def test_legacy_v04_artifacts_match_same_location_when_one_fingerprint_is_missing(moved_rsa):
    (_, cbom, document), _ = moved_rsa
    legacy_audit = document.model_dump(mode="json")
    legacy_audit["findings"][0]["evidence"].pop("fingerprint")
    legacy_cbom = json.loads(json.dumps(cbom))
    legacy_cbom["components"][0]["properties"] = [
        prop for prop in legacy_cbom["components"][0]["properties"] if "occurrence-fingerprint" not in prop["name"]
    ]
    for old, new in ((legacy_audit, document.model_dump(mode="json")), (legacy_cbom, cbom)):
        delta = compare_documents(old, new)
        assert delta["added"] == delta["resolved"] == delta["regressions"] == delta["relocated"] == []
        assert len(delta["persisting"]) == 1


def test_identical_hits_number_occurrences_deterministically(tmp_path):
    old, _, _ = _scan(tmp_path / "before", _IMPORT + (_GENERATION + "\n") * 2)
    new, _, _ = _scan(tmp_path / "after", _IMPORT + "# new header\n\n" + (_GENERATION + "\n") * 2)
    old_ids = [item.fingerprint for item in old]
    assert len(set(old_ids)) == 2
    assert [item.fingerprint for item in new] == old_ids
    features = {item.finding_id: statement_feature(_GENERATION, "python") for item in old}
    assert [item.fingerprint for item in assign_fingerprints(reversed(old), features)] == list(reversed(old_ids))


def test_statement_feature_redacts_and_preserves_literals():
    a = statement_feature('sign(host="https://example.test/#live", token="sk-firstFixtureSecretX") # keep', "python")
    b = statement_feature('sign( host = "https://example.test/#live", token="sk-secondFixtureSecretY") # changed', "python")
    assert a == b
    assert "FixtureSecret" not in a
    assert "#live" in a and "changed" not in b
    assert a != statement_feature('sign(host="https://example.test/#other", token="sk-firstFixtureSecretX")', "python")
    assert statement_feature("sign(value // 2) # division", "python") != statement_feature("sign(value // 3)", "python")
    assert statement_feature('sign("a//b", /[//]/) // comment', "typescript") == statement_feature(
        'sign("a//b", /[//]/) // changed', "typescript",
    )
    assert statement_feature('sign("a//b", /[//]/)', "typescript") != statement_feature(
        'sign("a//c", /[//]/)', "typescript",
    )
    assert statement_feature("return /[//]a/; // note", "javascript") == statement_feature(
        "return /[//]a/; // updated note", "javascript",
    )
    assert statement_feature("return /[//]a/;", "javascript") != statement_feature(
        "return /[//]b/;", "javascript",
    )


def test_semgrep_fingerprint_masks_secret_beginning_outside_hit_span(tmp_path, monkeypatch):
    repository = tmp_path / "repository"
    repository.mkdir()
    source_file = repository / "keys.py"
    output = json.dumps({"results": [{
        "check_id": "rsa-auditor-python-rsa",
        "path": "keys.py",
        "start": {"line": 7},
        "end": {"line": 7},
    }]})
    monkeypatch.setattr(
        semgrep_adapter.subprocess, "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=output),
    )

    def read_source(path):
        return Source(path, path.relative_to(repository).as_posix(), path.read_text(encoding="utf-8"))

    def run(variant):
        source_file.write_text(
            'private_key = """line one\nline two\nline three\nline four\nline five\nline six\n'
            f'{variant}\n"""\n', encoding="utf-8",
        )
        scratch = tmp_path / variant
        scratch.mkdir()
        result, skipped = semgrep_adapter._run(tmp_path / "semgrep", repository, scratch, [source_file], read_source)
        assert not skipped
        finding, = assign_fingerprints(result.findings, result.statement_features)
        assert finding.start_line == 7
        assert result.statement_features[finding.finding_id] == "[]"
        return finding.fingerprint

    assert run("first-fixture-value") == run("second-fixture-value")


def _policy(path, fingerprint):
    path.write_text(
        f"waivers:\n  - fingerprint: '{fingerprint}'\n    owner: platform\n    reason: in transition\n"
        "    expires: '2026-12-31'\n", encoding="utf-8",
    )
    return read_waivers(path)


def test_fingerprint_waiver_matches_after_relocation_and_preserves_audit(moved_rsa, tmp_path):
    (old, _, _), (new, cbom, document) = moved_rsa
    assert old[0].finding_id != new[0].finding_id
    waivers = _policy(tmp_path / "waivers.yaml", old[0].fingerprint)
    waived = apply_waivers(document, waivers, today=_TODAY)
    assert is_waived(waived.findings[0])
    assert waived.findings[0].hndl_risk_tier == document.findings[0].hndl_risk_tier
    _, empty, _ = _scan(tmp_path / "empty", "# no findings\n")
    delta = compare_documents(empty, cbom, waivers=waivers, today=_TODAY)
    assert delta["regressions"] == []
    assert delta["added"][0]["waiver"]["active"] is True


def test_duplicate_fingerprint_cannot_pair_occurrences_or_waive_a_regression(moved_rsa, tmp_path):
    (old, _, old_doc), (_, _, new_doc) = moved_rsa
    before = old_doc.model_dump(mode="json")
    duplicate = json.loads(json.dumps(before["findings"][0]))
    duplicate["evidence"]["start_line"] += 1
    duplicate["evidence"]["end_line"] += 1
    before["findings"].append(duplicate)
    after = new_doc.model_dump(mode="json")
    after["findings"][0]["hndl_risk_tier"] = "P0"
    delta = compare_documents(before, after)
    assert delta["relocated"] == []
    assert len(delta["resolved"]) == 2
    assert delta["regressions"] == delta["added"]

    # An imported current artifact that repeats a supposedly unique key
    # cannot use one fingerprint waiver to suppress both entries.
    duplicate_after = json.loads(json.dumps(after["findings"][0]))
    duplicate_after["evidence"]["start_line"] += 1
    duplicate_after["evidence"]["end_line"] += 1
    after["findings"].append(duplicate_after)
    waivers = _policy(tmp_path / "waivers.yaml", old[0].fingerprint)
    delta = compare_documents(before, after, waivers=waivers, today=_TODAY)
    assert len(delta["regressions"]) == 2
    assert "waivers" not in delta


def test_imported_fingerprint_cannot_pair_different_files(moved_rsa):
    (_, _, old_doc), (_, _, new_doc) = moved_rsa
    before = old_doc.model_dump(mode="json")
    after = new_doc.model_dump(mode="json")
    after["findings"][0]["evidence"]["file_path"] = "other/keys.py"
    after["findings"][0]["hndl_risk_tier"] = "P0"
    delta = compare_documents(before, after)
    assert delta["relocated"] == delta["persisting"] == []
    assert len(delta["added"]) == len(delta["resolved"]) == 1
    assert delta["added"] == delta["regressions"]


@pytest.mark.parametrize("selectors", [
    "fingerprint: '0123456789abcdef', finding_id: 'old'",
    "fingerprint: '0123456789abcdef', file_path: 'app/keys.py', algorithm: 'RSA-2048'",
    "fingerprint: 'ABCDEF0123456789'",
    "file_path: '../outside.py', algorithm: 'RSA-2048'",
    "file_path: 'https:/example.invalid/keys.py', algorithm: 'RSA-2048'",
])
def test_waiver_rejects_nonexclusive_or_unsafe_selectors(tmp_path, selectors):
    policy = tmp_path / "waivers.yaml"
    policy.write_text(
        f"[{{owner: pki, reason: scheduled, expires: 2027-01-01, {selectors}}}]",
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        read_waivers(policy)
