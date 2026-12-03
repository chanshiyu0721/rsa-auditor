"""Export audit findings as SARIF 2.1.0 for static analysis consumers."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from .. import __version__
from ..auditor.waivers import is_waived
from ..pqc import is_classical_audit_asset, is_pqc_algorithm
from .markdown_report import AuditDocument, ReportFinding, safe_text

_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
_URI_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_LEVELS = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}
_RULES = (
    (
        "PQC-P0-KEY-EXCHANGE",
        "Review a high-priority key exchange",
        "Review long-lived data exposure and confirm peer support for a post-quantum or hybrid exchange.",
        "error",
    ),
    (
        "PQC-P1-CLASSICAL-CRYPTO",
        "Review a classical public-key dependency",
        "Find the relying parties and verify protocol and format constraints before a migration.",
        "error",
    ),
    (
        "PQC-PROTOCOL-LOCKED-SECP256K1",
        "Review a secp256k1 protocol constraint",
        "Coordinate any algorithm change with the owners of the protocol and its relying parties.",
        "warning",
    ),
    (
        "PQC-HYBRID-VERIFY",
        "Verify post-quantum or hybrid integration",
        "Confirm deployed versions, negotiated behavior, and peer compatibility using deployment evidence.",
        "warning",
    ),
    (
        "PQC-REVIEW",
        "Review a cryptographic asset",
        "Confirm the asset's purpose and identify any application or protocol migration constraints.",
        "warning",
    ),
    (
        "PQC-INFORMATIONAL",
        "Record an informational audit finding",
        "Use this entry for audit context.",
        "note",
    ),
)
_RULE_INDEX = {rule[0]: index for index, rule in enumerate(_RULES)}


def _repository_uri(file_path: str) -> str:
    path = safe_text(file_path.replace("\\", "/"))
    if (
        not path or _URI_SCHEME.match(path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or not path.isprintable()
    ):
        raise ValueError("SARIF locations must use safe repository-relative paths")
    # Encode literal percent signs, fragments and other URI syntax as filename bytes.
    return quote(path, safe="/")


def _suppressed_by_review(finding: ReportFinding) -> bool:
    return (
        finding.is_false_positive
        or finding.protocol_boundary == "test_or_mock"
        or finding.recommended_action == "IgnoreTestOrMock"
    )


def _rule_id(finding: ReportFinding, suppressed: bool) -> str:
    name, curve = finding.evidence.algorithm, finding.evidence.curve or ""
    priority = finding.hndl_risk_tier
    if suppressed:
        return "PQC-INFORMATIONAL"
    if finding.recommended_action == "ProtocolLockedManualReview" and (
        "secp256k1" in name.casefold() or curve.casefold() == "secp256k1"
    ):
        return "PQC-PROTOCOL-LOCKED-SECP256K1"
    if is_pqc_algorithm(name):
        return "PQC-HYBRID-VERIFY"
    if priority == "P0" and finding.crypto_role == "key_exchange":
        return "PQC-P0-KEY-EXCHANGE"
    if priority == "P1" and is_classical_audit_asset(name, finding.crypto_role):
        return "PQC-P1-CLASSICAL-CRYPTO"
    return "PQC-INFORMATIONAL" if priority == "P3" else "PQC-REVIEW"


def _sarif_result(finding: ReportFinding, suppressed: bool) -> dict[str, Any]:
    evidence = finding.evidence
    if evidence.end_line < evidence.start_line:
        raise ValueError("SARIF finding ends before its starting line")
    rule_id = _rule_id(finding, suppressed)
    rule_index = _RULE_INDEX[rule_id]
    title = _RULES[rule_index][1]
    priority = safe_text(finding.hndl_risk_tier)
    action = safe_text(finding.recommended_action)
    printable_name = "".join(char for char in evidence.algorithm if char.isprintable() or char.isspace())
    algorithm = " ".join(safe_text(printable_name).split())
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "ruleIndex": rule_index,
        "level": "note" if suppressed else _LEVELS[priority],
        "message": {"text": f"{title}. {algorithm}. Priority {priority}. Review action {action}."},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": _repository_uri(evidence.file_path)},
                "region": {"startLine": evidence.start_line, "endLine": evidence.end_line},
            },
        }],
        "properties": {"auditPriority": priority, "recommendedAction": action},
    }
    if evidence.fingerprint is not None:
        result["partialFingerprints"] = {"rsaAuditorFingerprint/v1": evidence.fingerprint}
    # Keep waived findings visible in the file. The reason and owner remain in
    # the audit report, where they do not become GitHub code scanning metadata.
    if is_waived(finding):
        justification = "An active audit waiver covers this finding."
    elif suppressed:
        justification = "Local review excluded a test, mock, or false positive."
    else:
        return result
    result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": justification}]
    return result


def build_sarif(document: AuditDocument, *, include_suppressed: bool = False) -> dict[str, Any]:
    """Build a SARIF log without exporting snippets or model-written explanations."""
    results = []
    ordered = sorted(document.findings, key=lambda item: (
        item.evidence.file_path, item.evidence.start_line, item.evidence.end_line, item.finding_id,
    ))
    for finding in ordered:
        suppressed = _suppressed_by_review(finding)
        if not suppressed or include_suppressed:
            results.append(_sarif_result(finding, suppressed))
    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "rsa-auditor",
                "semanticVersion": safe_text(__version__),
                "informationUri": "https://github.com/chanshiyu0721/rsa-auditor",
                "rules": [
                    {
                        "id": rule_id,
                        "shortDescription": {"text": short},
                        "fullDescription": {"text": full},
                        "defaultConfiguration": {"level": level},
                    }
                    for rule_id, short, full, level in _RULES
                ],
            }},
            "results": results,
        }],
    }
