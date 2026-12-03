"""Build a sanitized, portable audit document and its Markdown representation."""

from collections import Counter
import re
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field

from ..auditor.knowledge import _sources
from ..auditor.schemas import AuditedFinding, AuditMode
from ..auditor.waivers import WaiverAnnotation, expiry_warning
from ..models import Confidence, Fingerprint, LineNumber, RawFinding, ScanSummary
from ..pqc import is_classical_audit_asset, is_pqc_algorithm
from ..security.redactor import redact_text


_DISPLAY_CONTROL = re.compile(r"[\x00-\x08\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_BARE_URI = re.compile(r"\b(https?|ftp)://", re.IGNORECASE)
_BARE_WWW = re.compile(r"\b(www)\.", re.IGNORECASE)
_BARE_EMAIL = re.compile(r"(?<=[\w.+%-])@(?=[\w-]+\.)")


def safe_text(value: str) -> str:
    return redact_text(value).text


class FindingEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file_path: str
    start_line: LineNumber
    end_line: LineNumber
    scanner: str
    language: str
    symbol_name: str
    asset_type: str
    algorithm: str
    usage_hint: str
    confidence: Confidence
    fingerprint: Fingerprint | None = None
    library: str | None = None
    library_version: str | None = None
    key_size: int | None = None
    curve: str | None = None

    @classmethod
    def from_finding(cls, finding: RawFinding) -> "FindingEvidence":
        fields = {name: getattr(finding, name) for name in cls.model_fields}
        return cls.model_validate({
            name: safe_text(value) if isinstance(value, str) else value
            for name, value in fields.items()
        })


class ReportFinding(AuditedFinding):
    evidence: FindingEvidence
    waiver: WaiverAnnotation | None = None


class AuditDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: AuditMode
    summary: ScanSummary
    cbom_component_count: int = Field(ge=0)
    redacted_count: int = Field(ge=0)
    warnings: list[str] = Field(default_factory=list)
    findings: list[ReportFinding]


def build_audit_document(
    raw: list[RawFinding],
    decisions: list[AuditedFinding],
    summary: ScanSummary,
    *,
    mode: AuditMode,
    cbom_component_count: int,
    redacted_count: int,
    warnings: list[str],
) -> AuditDocument:
    by_id = {decision.finding_id: decision for decision in decisions}
    if set(by_id) != {finding.finding_id for finding in raw}:
        raise ValueError("audit decisions do not cover the scan evidence")
    entries = []
    for finding in raw:
        fields = by_id[finding.finding_id].model_dump()
        for field in ("rationale", "migration_notes"):
            fields[field] = safe_text(fields[field])
        entries.append(ReportFinding(**fields, evidence=FindingEvidence.from_finding(finding)))

    safe_summary = summary.model_copy(update={
        "target_name": safe_text(summary.target_name),
        "warnings": [safe_text(warning) for warning in summary.warnings],
        "skipped_files": [safe_text(path_and_reason) for path_and_reason in summary.skipped_files],
        "unreadable_directories": [safe_text(path) for path in summary.unreadable_directories],
        "dependencies": [
            dependency.model_copy(update={
                field: safe_text(value)
                for field, value in dependency.model_dump().items()
                if isinstance(value, str)
            })
            for dependency in summary.dependencies
        ],
    })
    return AuditDocument(
        mode=mode,
        summary=safe_summary,
        cbom_component_count=cbom_component_count,
        redacted_count=redacted_count,
        warnings=[safe_text(warning) for warning in warnings],
        findings=entries,
    )


def _escape(text: object) -> str:
    value = " ".join(safe_text(_DISPLAY_CONTROL.sub("", str(text))).split())
    # GFM can make a clickable link from plain text even when brackets are escaped.
    value = _BARE_URI.sub(r"\1[:]//", value)
    value = _BARE_WWW.sub(r"\1[.]", value)
    value = _BARE_EMAIL.sub("[@]", value)
    value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in "\\`*_{}[]!#|~":
        value = value.replace(char, "\\" + char)
    return value


def _escape_version(text: str) -> str:
    """Preserve >= in inline version fields. HTML and other Markdown stay escaped."""
    return _escape(text).replace("&gt;=", ">=")


def _reference_url(url: str) -> str:
    if any(char.isspace() or char in '<>"\\' for char in url):
        return ""
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ""
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return ""
    return url


def _waiver_text(waiver: WaiverAnnotation) -> str:
    state = "已豁免（门禁跳过）" if waiver.active else "**豁免已过期，需重新评审**"
    return (
        f"{state} · 负责人：{_escape(waiver.owner)} · 到期：{_escape(waiver.expires)}"
        f" · 原因：{_escape(waiver.reason)}"
    )


def render_markdown(document: AuditDocument) -> str:
    """Render only selected evidence fields, never source snippets."""
    tiers = ("P0", "P1", "P2", "P3")
    counts = Counter(item.hndl_risk_tier for item in document.findings)
    actions = Counter(item.recommended_action for item in document.findings)
    classical = pqc = ignored_tests = 0
    for item in document.findings:
        if item.protocol_boundary == "test_or_mock":
            ignored_tests += 1
        elif item.is_production_code and not item.is_false_positive:
            if is_pqc_algorithm(item.evidence.algorithm):
                pqc += 1
            elif is_classical_audit_asset(item.evidence.algorithm, item.crypto_role):
                classical += 1
    summary = document.summary
    lines = [
        "# 密码学资产审查报告", "",
        f"- 目标：{_escape(summary.target_name)}",
        f"- 审查模式：{_escape(document.mode)}",
        f"- 扫描文件：{summary.files_scanned}；CBOM 组件：{document.cbom_component_count}"
        f"；审查发现：{len(document.findings)}",
        f"- 资产类型概览：经典待评估资产 {classical} 条 / 已采用 PQC 或混合资产 {pqc} 条 / 测试忽略 {ignored_tests} 条",
        f"- 本地审查证据脱敏命中：{document.redacted_count}",
        f"- Semgrep：{'已跳过' if summary.semgrep_skipped else '已运行本地规则'}",
    ]
    active = sum(item.waiver is not None and item.waiver.active for item in document.findings)
    expired = sum(item.waiver is not None and not item.waiver.active for item in document.findings)
    if active or expired:
        lines.append(f"- 豁免命中：有效 {active} 条 / 已过期 {expired} 条")
    if expired:
        lines.extend(["", f"> **警告：{expiry_warning(expired)}**"])
    lines.extend([
        "", "本报告基于静态证据。运行版本、线上握手和证书链信任状态由维护团队另行核对。",
        "", "## 优先级与建议分布", "",
        "| 优先级 | 数量 |", "| --- | ---: |",
    ])
    lines.extend(f"| {tier} | {counts[tier]} |" for tier in tiers)
    lines.extend(["", "| 建议标签 | 数量 |", "| --- | ---: |"])
    lines.extend(f"| {_escape(action)} | {count} |" for action, count in sorted(actions.items()))
    if not actions:
        lines.append("| 无发现 | 0 |")

    lines.extend(["", "## 扫描覆盖", ""])
    if summary.files_discovered or not summary.files_scanned:
        lines.append(
            f"- 发现 {summary.files_discovered} / 成功扫描 {summary.files_scanned} / 跳过 {summary.files_skipped}"
        )
    else:
        lines.append(f"- 成功扫描 {summary.files_scanned}。该历史快照未记录发现和跳过数量。")
    if summary.skipped_files:
        reasons = Counter(entry.rpartition(": ")[2] for entry in summary.skipped_files)
        lines.append("- 跳过原因：" + "、".join(f"{_escape(reason)} {count}" for reason, count in sorted(reasons.items())))
        lines.extend(["", "### 跳过的文件", ""])
        lines.extend(f"- {_escape(entry)}" for entry in summary.skipped_files)
    if summary.unreadable_directories:
        lines.extend(["", f"### 无法列出内容的目录（{len(summary.unreadable_directories)}）", ""])
        lines.extend(f"- {_escape(path)}" for path in summary.unreadable_directories)
    if summary.parser_modes:
        for mode, count in sorted(summary.parser_modes.items()):
            lines.append(f"- {_escape(mode)}：{count}")
    for warning in summary.warnings + document.warnings:
        if not expired or warning != expiry_warning(expired):
            lines.append(f"- {_escape(warning)}")
    if summary.dependencies:
        lines.extend([
            "", "### 声明的库与运行时", "", "| 位置 | 库 / 运行时 | 声明 | 记录类型 |",
            "| --- | --- | --- | --- |",
        ])
        for dep in summary.dependencies:
            lines.append(
                f"| {_escape(dep.file_path)}:{dep.start_line} | {_escape(dep.library)} "
                f"| {_escape_version(dep.version or '未知')} | {_escape(dep.definition)} |"
            )

    lines.extend(["", "## 发现与人工迁移评估", ""])
    known_references = {(item["title"], item["url"], item["source_version"]) for item in _sources()}
    ordered = sorted(document.findings, key=lambda item: (
        item.hndl_risk_tier, item.evidence.file_path, item.evidence.start_line, item.finding_id,
    ))
    if not ordered:
        lines.append("本次覆盖的文件中未发现匹配项。")
    for item in ordered:
        evidence = item.evidence
        location = f"{_escape(evidence.file_path)}:{evidence.start_line}"
        if evidence.end_line != evidence.start_line:
            location += f"–{evidence.end_line}"
        lines.extend([
            f"### {item.hndl_risk_tier} · {_escape(evidence.algorithm)}", "",
            f"- 位置：{location}（{_escape(evidence.symbol_name)}）",
            f"- 用途：{_escape(item.crypto_role)}；协议边界：{_escape(item.protocol_boundary)}"
            f"；置信度：{_escape(evidence.confidence)}",
            f"- 库或运行时：{_escape(evidence.library or '未知')}"
            f"；声明版本：{_escape_version(evidence.library_version or '未知，待人工核查')}",
            f"- 审查建议：{_escape(item.recommended_action)}",
            f"- 风险依据：{_escape(item.rationale)}",
            f"- 人工核对：{_escape(item.migration_notes)}",
        ])
        if evidence.fingerprint is not None:
            lines.append(f"- 稳定指纹：`{evidence.fingerprint}`")
        if item.waiver is not None:
            lines.append(f"- 豁免：{_waiver_text(item.waiver)}")
        for reference in item.references:
            # Audited JSON supplied to report may have been edited since the scan.
            if (reference.title, reference.url, reference.source_version) not in known_references:
                continue
            link = _reference_url(reference.url)
            if link:
                title = _escape(reference.title)
                version = _escape(reference.source_version)
                lines.append(f"- 资料：[{title}](<{link}>)（{version}）")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
