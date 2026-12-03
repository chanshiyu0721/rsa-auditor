"""Compare validated CBOM or audit snapshots without contacting a model."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import date
import re
from typing import Any, Literal

from pydantic import ValidationError

from ..auditor.waivers import WaiverAnnotation, WaiverSet, utc_today
from ..cbom.cyclonedx import (
    OCCURRENCE_FINGERPRINT_PREFIX,
    occurrence_finding_property,
    occurrence_fingerprint_property,
)
from ..cbom.validator import validate_cbom
from ..pqc import is_classical_audit_asset, is_classical_public_key, is_pqc_algorithm
from .markdown_report import AuditDocument, _escape, _waiver_text, safe_text

DocumentKind = Literal["cbom", "audit"]
_TIERS = ("P0", "P1", "P2", "P3")
_PUBLIC_KEY_PRIMITIVES = {"pke", "key-agree", "signature", "kem"}
_SHORT_ID = re.compile(r"[0-9a-f]{16}")


def _display(text: str) -> str:
    # Make imported evidence safe for both JSON and Markdown/terminal output.
    return "".join(char if char.isprintable() else " " for char in safe_text(text))


@dataclass(frozen=True, slots=True)
class _Identity:
    asset_type: str
    name: str
    location: str | None
    line: int | None
    symbol: str | None

    def sort_key(self) -> tuple[str, str, str, int, str]:
        return (
            self.asset_type, self.name, self.location or "",
            -1 if self.line is None else self.line, self.symbol or "",
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "asset_type": _display(self.asset_type),
            "name": _display(self.name),
            "location": _display(self.location) if self.location is not None else None,
            "line": self.line,
            "symbol": _display(self.symbol) if self.symbol is not None else None,
        }


@dataclass(frozen=True, slots=True)
class _Entry:
    classical: bool = False
    pqc_or_hybrid: bool = False
    priority: str | None = None
    action: str | None = None
    regression_eligible: bool = False
    waiver: WaiverAnnotation | None = None
    fingerprint: str | None = None

    def decision(self) -> dict[str, str | None]:
        return {"priority": self.priority, "action": self.action}

    def as_dict(self, identity: _Identity, kind: DocumentKind) -> dict[str, Any]:
        row = identity.as_dict()
        if kind == "cbom":
            row.update(
                classical_level_zero=self.classical,
                classical_public_key=self.regression_eligible,
                pqc_or_hybrid=self.pqc_or_hybrid,
            )
        else:
            row.update(self.decision())
        if self.fingerprint is not None:
            row["fingerprint"] = self.fingerprint
        if self.waiver is not None:
            row["waiver"] = self.waiver.model_dump(mode="json")
        return row


_Snapshot = dict[_Identity, _Entry]
_OccurrenceIds = dict[_Identity, set[str]]
_FingerprintKey = tuple[str, str, str]


def _document_kind(payload: object) -> DocumentKind:
    if isinstance(payload, dict):
        if "bomFormat" in payload or "specVersion" in payload:
            return "cbom"
        if "findings" in payload or "summary" in payload or "mode" in payload:
            return "audit"
    raise ValueError("expected a CycloneDX 1.6 CBOM or an audited_findings.json document")


def _cbom_snapshot(payload: dict, waivers: WaiverSet | None, today: date) -> _Snapshot:
    snapshot: _Snapshot = {}
    finding_ids: _OccurrenceIds = {}
    fingerprints: _OccurrenceIds = {}
    components = list(payload.get("components", []))
    if root_component := payload.get("metadata", {}).get("component"):
        components.append(root_component)
    while components:
        asset = components.pop()
        components.extend(asset.get("components", []))
        if asset["type"] != "cryptographic-asset":
            continue
        name = asset["name"]
        properties = asset["cryptoProperties"]
        asset_type = properties["assetType"]
        algorithm_properties = properties.get("algorithmProperties", {})
        classical = asset_type == "algorithm" and algorithm_properties.get("nistQuantumSecurityLevel") == 0
        pqc_or_hybrid = asset_type == "algorithm" and is_pqc_algorithm(name)
        classical_public_key = classical and not pqc_or_hybrid and (
            is_classical_public_key(name) or algorithm_properties.get("primitive") in _PUBLIC_KEY_PRIMITIVES
        )
        properties_by_name: dict[str, set[str]] = {}
        for prop in asset.get("properties", []):
            value = prop.get("value")
            valid = isinstance(value, str) and _SHORT_ID.fullmatch(value)
            if prop["name"].startswith(OCCURRENCE_FINGERPRINT_PREFIX) and not valid:
                raise ValueError("CBOM contains an invalid occurrence fingerprint")
            if valid:
                properties_by_name.setdefault(prop["name"], set()).add(value)
        occurrences = asset.get("evidence", {}).get("occurrences") or [{}]
        for evidence in occurrences:
            key = _Identity(
                asset_type, name, evidence.get("location") or None, evidence.get("line"),
                evidence.get("symbol") or None,
            )
            if properties_by_name and key.location is not None and key.line is not None and key.symbol is not None:
                position = (key.location, key.line, key.symbol)
                if ids := properties_by_name.get(occurrence_finding_property(*position)):
                    finding_ids.setdefault(key, set()).update(ids)
                if ids := properties_by_name.get(occurrence_fingerprint_property(*position)):
                    fingerprints.setdefault(key, set()).update(ids)
            previous = snapshot.get(key, _Entry())
            snapshot[key] = _Entry(
                classical=previous.classical or classical,
                pqc_or_hybrid=previous.pqc_or_hybrid or pqc_or_hybrid,
                regression_eligible=previous.regression_eligible or classical_public_key,
            )
    for identity, values in fingerprints.items():
        if len(values) > 1:
            raise ValueError("CBOM contains conflicting fingerprints for the same occurrence")
        snapshot[identity] = replace(snapshot[identity], fingerprint=next(iter(values)))
    _apply_snapshot_waivers(snapshot, finding_ids, waivers, today)
    return snapshot


def _audit_snapshot(document: AuditDocument, waivers: WaiverSet | None, today: date) -> _Snapshot:
    snapshot: _Snapshot = {}
    finding_ids: _OccurrenceIds = {}
    for finding in document.findings:
        evidence = finding.evidence
        if evidence.end_line < evidence.start_line:
            raise ValueError("audit finding ends before its starting line")
        key = _Identity(evidence.asset_type, evidence.algorithm, evidence.file_path,
                        evidence.start_line, evidence.symbol_name)
        finding_ids.setdefault(key, set()).add(finding.finding_id)
        entry = _Entry(
            priority=finding.hndl_risk_tier,
            action=finding.recommended_action,
            fingerprint=evidence.fingerprint,
            regression_eligible=(
                finding.hndl_risk_tier in {"P0", "P1"}
                and finding.is_production_code
                and not finding.is_false_positive
                and finding.protocol_boundary != "test_or_mock"
                and finding.recommended_action != "IgnoreTestOrMock"
                and is_classical_audit_asset(evidence.algorithm, finding.crypto_role)
            ),
        )
        previous = snapshot.get(key)
        if previous is not None:
            if previous.decision() != entry.decision():
                raise ValueError("audit contains conflicting decisions for the same occurrence")
            if previous.fingerprint and entry.fingerprint and previous.fingerprint != entry.fingerprint:
                raise ValueError("audit contains conflicting fingerprints for the same occurrence")
            entry = replace(
                entry,
                fingerprint=entry.fingerprint or previous.fingerprint,
                regression_eligible=entry.regression_eligible or previous.regression_eligible,
            )
        snapshot[key] = entry
    _apply_snapshot_waivers(snapshot, finding_ids, waivers, today)
    return snapshot


def _fingerprint_key(identity: _Identity, entry: _Entry) -> _FingerprintKey | None:
    # A certificate's evidence can appear on several generated CBOM assets.
    if entry.fingerprint is not None:
        return (identity.asset_type, identity.name, entry.fingerprint)
    return None


def _by_fingerprint(snapshot: _Snapshot) -> dict[_FingerprintKey, list[_Identity]]:
    indexed: dict[_FingerprintKey, list[_Identity]] = {}
    for identity, entry in snapshot.items():
        if key := _fingerprint_key(identity, entry):
            indexed.setdefault(key, []).append(identity)
    return indexed


def _apply_snapshot_waivers(
    snapshot: _Snapshot, finding_ids: _OccurrenceIds, waivers: WaiverSet | None, today: date,
) -> None:
    if waivers is None:
        return
    positions: dict[str, set[tuple[str | None, int | None, str | None]]] = {}
    for key, entry in snapshot.items():
        if entry.fingerprint is not None:
            positions.setdefault(entry.fingerprint, set()).add((key.location, key.line, key.symbol))
    for identity, entry in snapshot.items():
        ids = finding_ids.get(identity, set())
        unique_fingerprint = entry.fingerprint is not None and len(positions[entry.fingerprint]) == 1
        annotation = waivers.match(
            finding_id=next(iter(ids)) if len(ids) == 1 else None,
            file_path=identity.location, algorithm=identity.name, today=today,
            fingerprint=entry.fingerprint if unique_fingerprint else None,
        )
        if annotation is not None:
            snapshot[identity] = replace(entry, waiver=annotation)


def _matched_occurrences(before: _Snapshot, after: _Snapshot) -> dict[_Identity, _Identity]:
    previous_fingerprints, current_fingerprints = _by_fingerprint(before), _by_fingerprint(after)
    matched = {}
    for key in previous_fingerprints.keys() & current_fingerprints.keys():
        previous, current = previous_fingerprints[key], current_fingerprints[key]
        if (
            len(previous) == len(current) == 1
            and previous[0].location == current[0].location
            and previous[0].symbol == current[0].symbol
        ):
            matched[previous[0]] = current[0]
    used = set(matched.values())
    for identity in before.keys() & after.keys():
        if identity in matched or identity in used:
            continue
        previous, current = before[identity].fingerprint, after[identity].fingerprint
        # Old reports can match by location. Equal, duplicated fingerprints
        # may only be disambiguated by the same exact location.
        if previous is None or current is None or previous == current:
            matched[identity] = identity
    return matched


def _snapshot(kind: DocumentKind, payload: object, waivers: WaiverSet | None, today: date) -> _Snapshot:
    if kind == "cbom":
        if errors := validate_cbom(payload):
            raise ValueError("\n".join(errors))
        return _cbom_snapshot(payload, waivers, today)
    try:
        document = AuditDocument.model_validate(payload, strict=True)
    except ValidationError as error:
        locations = [
            "/".join(_display(str(part)) for part in issue["loc"]) or "/"
            for issue in error.errors(include_input=False)
        ]
        raise ValueError(f"invalid audit document at {', '.join(locations)}") from None
    return _audit_snapshot(document, waivers, today)


def _counts(kind: DocumentKind, snapshot: _Snapshot) -> dict[str, int]:
    if kind == "audit":
        return {
            "findings": len(snapshot),
            **{tier: sum(item.priority == tier for item in snapshot.values()) for tier in _TIERS},
        }
    assets = {(key.asset_type, key.name) for key in snapshot}
    classical = [(key.asset_type, key.name) for key, entry in snapshot.items() if entry.classical]
    pqc = [(key.asset_type, key.name) for key, entry in snapshot.items() if entry.pqc_or_hybrid]
    return {
        "assets": len(assets),
        "occurrences": len(snapshot),
        "classical_assets": len(set(classical)),
        "classical_occurrences": len(classical),
        "pqc_or_hybrid_assets": len(set(pqc)),
        "pqc_or_hybrid_occurrences": len(pqc),
    }


def compare_documents(
    baseline: object, current: object, *, waivers: WaiverSet | None = None, today: date | None = None,
) -> dict[str, Any]:
    """Compare evidence; only an explicit waiver policy can change the current gate."""
    as_of = today if today is not None else utc_today()
    snapshots: list[_Snapshot] = []
    kinds: list[DocumentKind] = []
    for label, payload in (("baseline", baseline), ("current", current)):
        try:
            kind = _document_kind(payload)
            snapshots.append(_snapshot(kind, payload, waivers, as_of))
            kinds.append(kind)
        except ValueError as error:
            raise ValueError(f"{label}: {error}") from None
    if kinds[0] != kinds[1]:
        raise ValueError("baseline and current must be the same document type")
    kind = kinds[0]
    before, after = snapshots
    before_counts, after_counts = _counts(kind, before), _counts(kind, after)
    result: dict[str, Any] = {
        "kind": kind,
        "summary": {
            "baseline": before_counts,
            "current": after_counts,
            "delta": {key: after_counts[key] - value for key, value in before_counts.items()},
        },
        "added": [],
        "resolved": [],
        "persisting": [],
        "relocated": [],
        "changed": [],
        "regressions": [],
    }
    active = sum(entry.waiver is not None and entry.waiver.active for entry in after.values())
    expired = sum(entry.waiver is not None and not entry.waiver.active for entry in after.values())
    if active or expired:
        result["waivers"] = {"active": active, "expired": expired}
    if expired:
        result["warnings"] = [f"{expired} 条当前资产的豁免已过期，需重新评审。"]
    matched = _matched_occurrences(before, after)
    for previous_identity in sorted(before, key=_Identity.sort_key):
        previous = before[previous_identity]
        identity = matched.get(previous_identity)
        if identity is None:
            result["resolved"].append(previous.as_dict(previous_identity, kind))
            continue
        entry = after[identity]
        row = entry.as_dict(identity, kind)
        if identity != previous_identity:
            row["relocation"] = {"before": previous_identity.as_dict(), "after": identity.as_dict()}
            result["relocated"].append(row)
        if kind == "audit" and previous.decision() != entry.decision():
            result["changed"].append({**row, "before": previous.decision(), "after": entry.decision()})
        else:
            result["persisting"].append(row)
    for identity in sorted(after.keys() - set(matched.values()), key=_Identity.sort_key):
        entry = after[identity]
        row = entry.as_dict(identity, kind)
        result["added"].append(row)
        if entry.regression_eligible and not (entry.waiver is not None and entry.waiver.active):
            result["regressions"].append(row)
    return result


_COUNT_LABELS = {
    "assets": "密码资产",
    "occurrences": "资产位置",
    "classical_assets": "经典算法资产（等级 0）",
    "classical_occurrences": "经典算法位置（等级 0）",
    "pqc_or_hybrid_assets": "PQC 或混合资产",
    "pqc_or_hybrid_occurrences": "PQC 或混合位置",
    "findings": "审查发现",
}


def _location(row: dict[str, Any]) -> str:
    location = _escape(row["location"]) if row["location"] is not None else "位置未知"
    if row["line"] is not None:
        location += f":{row['line']}"
    if row["symbol"] is not None:
        location += f" · {_escape(row['symbol'])}"
    return location


def render_diff_markdown(result: dict[str, Any]) -> str:
    """Render only sanitized evidence and decisions from the compact diff result."""
    kind = result["kind"]
    summary = result["summary"]
    lines = [
        "# 密码学资产变化报告", "",
        f"文件类型：{'CycloneDX 1.6 CBOM' if kind == 'cbom' else '审查发现'}", "",
    ]
    if counts := result.get("waivers"):
        lines.extend([f"当前资产豁免：有效 {counts['active']} 条 / 已过期 {counts['expired']} 条", ""])
    for warning in result.get("warnings", []):
        lines.extend([f"> **警告：{_escape(warning)}**", ""])
    lines.extend(["| 指标 | 基线 | 当前 | 净变化 |", "| --- | ---: | ---: | ---: |"])
    lines.extend(
        f"| {_COUNT_LABELS.get(name, name)} | {count} | {summary['current'][name]} "
        f"| {summary['delta'][name]:+d} |"
        for name, count in summary["baseline"].items()
    )
    sections = [
        ("added", "新增"), ("resolved", "已消除"),
        ("persisting", "持续且未变化" if kind == "audit" else "持续"),
        ("relocated", "位置迁移"),
    ]
    if kind == "audit":
        sections.append(("changed", "优先级或建议变化"))
    sections.append(("regressions", "命中回归规则"))
    for bucket, label in sections:
        rows = result[bucket]
        lines.extend(["", f"## {label}（{len(rows)}）", ""])
        if not rows:
            lines.append("无。")
        for row in rows:
            location = _location(row)
            if relocation := row.get("relocation"):
                location = f"{_location(relocation['before'])} → {location}"
            identity = f"{_escape(row['name'])} · {_escape(row['asset_type'])} · {location}"
            if bucket == "changed":
                lines.append(
                    f"- {identity} · {row['before']['priority']} / {row['before']['action']} "
                    f"→ {row['after']['priority']} / {row['after']['action']}"
                )
            elif kind == "audit":
                lines.append(f"- {identity} · {row['priority']} / {row['action']}")
            else:
                lines.append(f"- {identity}")
            if annotation := row.get("waiver"):
                lines.append(f"  - 豁免：{_waiver_text(WaiverAnnotation.model_validate(annotation))}")
    return "\n".join(lines) + "\n"
