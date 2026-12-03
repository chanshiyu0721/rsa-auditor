"""Score the production scanner and auditor against a labeled synthetic repository."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import perf_counter
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pydantic import BaseModel, ConfigDict, Field
import yaml

from rsa_auditor.auditor.gpt_auditor import audit_findings
from rsa_auditor.auditor.schemas import Action, AuditedFinding, AuditResult, CryptoRole
from rsa_auditor.cbom.cyclonedx import build_cbom
from rsa_auditor.cbom.validator import validate_cbom
from rsa_auditor.config import Settings
from rsa_auditor.models import RawFinding
from rsa_auditor.pqc import is_classical_audit_asset
from rsa_auditor.scanners.custom_rules import load_custom_rules
from rsa_auditor.scanners.orchestrator import scan_repository

_HERE = Path(__file__).resolve().parent
_CERTIFICATE = "positive/demo_certificate.crt"
Occurrence = tuple[str, int, str]


class _Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    file: str
    reason: str = Field(min_length=1)


class _Positive(_Case):
    line: int = Field(gt=0)
    algorithm: str
    role: CryptoRole
    action: Action | None = None

    @property
    def occurrence(self) -> Occurrence:
        return self.file, self.line, self.algorithm


class _Negative(_Case):
    criterion: Literal["no_detection", "no_classical_alert"]


class _Truth(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    schema_version: Literal[1] = Field(alias="schema")
    findings: list[_Positive] = Field(min_length=25)
    negative_cases: list[_Negative] = Field(min_length=15)


def _load_truth() -> _Truth:
    truth = _Truth.model_validate(yaml.safe_load((_HERE / "ground_truth.yaml").read_text(encoding="utf-8")))
    if len({item.occurrence for item in truth.findings}) != len(truth.findings):
        raise ValueError("Duplicate positive occurrence in ground truth")
    negative_files = {item.file for item in truth.negative_cases}
    if len(negative_files) != len(truth.negative_cases):
        raise ValueError("Duplicate negative file in ground truth")
    suppressed_files = {item.file for item in truth.negative_cases if item.criterion == "no_detection"}
    if suppressed_files.intersection(item.file for item in truth.findings):
        raise ValueError("Ground truth labels an inventory occurrence in a no-detection file")
    return truth


def _demo_certificate() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cbom-benchmark.example.test")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM)


def _prepare_corpus(destination: Path, truth: _Truth) -> tuple[int, int]:
    source = (_HERE / "fixtures").resolve()
    paths = {item.file for item in [*truth.findings, *truth.negative_cases]}
    line_counts = {}
    for relative in sorted(paths):
        portable = PurePosixPath(relative)
        if portable.as_posix() != relative or portable.is_absolute() or any(
            part in {".", ".."} or "\\" in part or ":" in part for part in portable.parts
        ):
            raise ValueError("Ground-truth paths must be normalized paths within the synthetic corpus")

        if relative == _CERTIFICATE:
            data = _demo_certificate()
        else:
            fixture = source.joinpath(*portable.parts)
            if fixture.resolve(strict=True) != fixture or not fixture.is_file():
                raise ValueError("Ground truth must refer to a bundled regular fixture")
            data = fixture.read_bytes()
        output = destination.joinpath(*portable.parts)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
        line_counts[relative] = len(data.splitlines())

    for item in truth.findings:
        if item.line > line_counts[item.file]:
            raise ValueError(f"Ground-truth location is outside its fixture: {item.file}:{item.line}")
    return len(paths), sum(line_counts.values())


def _ratio(numerator: int | float, denominator: int | float) -> float:
    return numerator / denominator if denominator else 0.0


def _location(occurrence: Occurrence) -> dict[str, str | int]:
    file, line, algorithm = occurrence
    return {"file": file, "line": line, "algorithm": algorithm}


def _score(
    findings: list[RawFinding], result: AuditResult, truth: _Truth,
) -> dict:
    expected = {item.occurrence: item for item in truth.findings}
    actual: dict[Occurrence, list[AuditedFinding]] = defaultdict(list)
    decisions = {item.finding_id: item for item in result.findings}
    for item in findings:
        actual[item.file_path, item.start_line, item.algorithm].append(decisions[item.finding_id])

    positives = expected.keys() & actual.keys()
    misses = expected.keys() - actual.keys()
    unexpected = actual.keys() - expected.keys()
    precision = _ratio(len(positives), len(actual))
    recall = _ratio(len(positives), len(expected))
    wrong_roles = []
    wrong_actions = []
    action_totals: Counter[str] = Counter()
    action_correct: Counter[str] = Counter()
    for key, label in expected.items():
        observed = actual.get(key, ())
        roles = sorted({item.crypto_role for item in observed})
        if roles != [label.role]:
            wrong_roles.append({**_location(key), "expected": label.role, "actual": roles})
        if label.action is not None:
            action_totals[label.action] += 1
            actions = sorted({item.recommended_action for item in observed})
            if actions == [label.action]:
                action_correct[label.action] += 1
            else:
                wrong_actions.append({**_location(key), "expected": label.action, "actual": actions})

    false_alarms = []
    for case in truth.negative_cases:
        matched = [
            _location(key) for key, audits in actual.items()
            if key[0] == case.file and (
                case.criterion == "no_detection"
                or any(_classical_alert(key[2], item) for item in audits)
            )
        ]
        if matched:
            false_alarms.append({"file": case.file, "criterion": case.criterion, "occurrences": matched})

    return {
        "true_positives": len(positives),
        "false_positives": len(unexpected),
        "false_negatives": len(misses),
        "precision": precision,
        "recall": recall,
        "f1": _ratio(2 * precision * recall, precision + recall),
        "negative_cases": len(truth.negative_cases),
        "negative_false_alarms": len(false_alarms),
        "false_positive_rate": _ratio(len(false_alarms), len(truth.negative_cases)),
        "role_accuracy": _ratio(len(expected) - len(wrong_roles), len(expected)),
        "action_accuracy": _ratio(action_correct.total(), action_totals.total()),
        "actions": {
            action: {"correct": action_correct[action], "total": total}
            for action, total in sorted(action_totals.items())
        },
        "misses": [_location(key) for key in sorted(misses)],
        "unexpected": [_location(key) for key in sorted(unexpected)],
        "false_alarms": false_alarms,
        "wrong_roles": wrong_roles,
        "wrong_actions": wrong_actions,
    }


def _classical_alert(algorithm: str, item: AuditedFinding) -> bool:
    return (
        item.is_production_code
        and not item.is_false_positive
        and item.recommended_action != "IgnoreTestOrMock"
        and item.hndl_risk_tier in {"P0", "P1"}
        and is_classical_audit_asset(algorithm, item.crypto_role)
    )


def _measure(
    findings: list[RawFinding], truth: _Truth, scan_seconds: float, files: int, lines: int,
    *, with_llm: bool = False,
) -> tuple[dict, AuditResult]:
    requests = 0

    def count_request() -> None:
        nonlocal requests
        requests += 1

    settings = Settings.from_env() if with_llm else Settings()
    started = perf_counter()
    result = audit_findings(findings, settings, use_llm=with_llm, on_request=count_request)
    audit_seconds = perf_counter() - started
    elapsed_ms = (scan_seconds + audit_seconds) * 1000
    return {
        "mode": result.mode,
        "request_count": requests,
        "audit_ms": audit_seconds * 1000,
        "scan_and_audit_ms": elapsed_ms,
        "ms_per_file": _ratio(elapsed_ms, files),
        "ms_per_10000_lines": _ratio(elapsed_ms * 10000, lines),
        "lines_per_second": _ratio(lines * 1000, elapsed_ms),
        "warnings": result.warnings,
        **_score(findings, result, truth),
    }, result


def _classification_changes(
    findings: list[RawFinding], offline: AuditResult, assisted: AuditResult,
) -> list[dict]:
    baseline = {item.finding_id: item for item in offline.findings}
    reviewed = {item.finding_id: item for item in assisted.findings}
    fields = ("crypto_role", "protocol_boundary", "recommended_action", "hndl_risk_tier", "is_false_positive")
    changes = []
    for item in findings:
        before, after = baseline[item.finding_id], reviewed[item.finding_id]
        changed = {
            field: {"offline": getattr(before, field), "llm": getattr(after, field)}
            for field in fields if getattr(before, field) != getattr(after, field)
        }
        if changed:
            key = item.file_path, item.start_line, item.algorithm
            changes.append({**_location(key), "changes": changed})
    return changes


def run_benchmark(*, with_llm: bool = False) -> dict:
    truth = _load_truth()
    rules = load_custom_rules(_HERE / "custom_rules.yaml")
    with TemporaryDirectory(prefix="rsa-auditor-benchmark-") as directory:
        corpus = Path(directory).resolve() / "synthetic"
        files, lines = _prepare_corpus(corpus, truth)
        started = perf_counter()
        findings, summary = scan_repository(corpus, custom_rules=rules)
        scan_seconds = perf_counter() - started

    cbom = build_cbom(findings, target_name="synthetic")
    errors = validate_cbom(cbom)
    if errors:
        raise RuntimeError("The benchmark CBOM failed production validation: " + "; ".join(errors))
    offline, offline_audit = _measure(findings, truth, scan_seconds, files, lines)
    report = {
        "positive_labels": len(truth.findings),
        "negative_labels": len(truth.negative_cases),
        "corpus_files": files,
        "corpus_lines": lines,
        "files_scanned": summary.files_scanned,
        "skipped_files": summary.skipped_files,
        "scan_warnings": summary.warnings,
        "parser_modes": summary.parser_modes,
        "semgrep_skipped": summary.semgrep_skipped,
        "raw_findings": len(findings),
        "cbom_components": len(cbom.get("components", [])),
        "cbom_valid": True,
        "scan_ms": scan_seconds * 1000,
        "offline": offline,
    }
    if with_llm:
        assisted, assisted_audit = _measure(findings, truth, scan_seconds, files, lines, with_llm=True)
        assisted["classification_changes"] = _classification_changes(findings, offline_audit, assisted_audit)
        report["llm"] = assisted
    return report


def _print_report(report: dict) -> None:
    print("# CBOM benchmark\n")
    print(
        f"{report['positive_labels']} positive occurrences, {report['negative_labels']} negative cases, "
        f"{report['files_scanned']}/{report['corpus_files']} files scanned, "
        f"{report['corpus_lines']} corpus lines, {report['cbom_components']} validated CBOM components"
    )
    print(f"\nShared scan time {report['scan_ms']:.2f} ms. Parser modes {report['parser_modes']}.\n")

    offline = report["offline"]
    assisted = report.get("llm")
    columns = [("Offline", offline)]
    if assisted is not None:
        columns.append(("LLM-assisted", assisted))

    def row(cells: list[str]) -> None:
        print("| " + " | ".join(cells) + " |")

    row(["Metric", *(title for title, _ in columns), *(["Change"] if assisted is not None else [])])
    row(["---"] * (len(columns) + (2 if assisted is not None else 1)))
    for label, field, fmt in (
        ("Audit mode", "mode", "s"),
        ("Inventory precision", "precision", ".2%"),
        ("Inventory recall", "recall", ".2%"),
        ("Inventory F1", "f1", ".2%"),
        ("Negative-case FPR", "false_positive_rate", ".2%"),
        ("Role accuracy", "role_accuracy", ".2%"),
        ("Action accuracy", "action_accuracy", ".2%"),
        ("Provider request attempts", "request_count", "d"),
        ("Audit time (ms)", "audit_ms", ".2f"),
        ("Scan + audit (ms/file)", "ms_per_file", ".2f"),
        ("Scan + audit (ms/10k corpus lines)", "ms_per_10000_lines", ".2f"),
        ("Scan + audit (lines/s)", "lines_per_second", ".0f"),
    ):
        values = [label, *(format(scores[field], fmt) for _, scores in columns)]
        if assisted is not None:
            change = f"{(assisted[field] - offline[field]) * 100:+.2f} pp" if fmt == ".2%" else ""
            values.append(change)
        row(values)
    for action in offline["actions"]:
        counts = [scores["actions"][action] for _, scores in columns]
        values = [action, *(f"{count['correct']}/{count['total']}" for count in counts)]
        row([*values, ""] if assisted is not None else values)

    for title, scores in columns:
        print(f"\n## {title} diagnostics\n")
        for field in ("misses", "unexpected", "false_alarms", "wrong_roles", "wrong_actions"):
            print(f"- {field.replace('_', ' ').capitalize()} ({len(scores[field])})")
            for evidence in scores[field]:
                print(f"  - {json.dumps(evidence)}")
        if "classification_changes" in scores:
            print(f"- Classification changes ({len(scores['classification_changes'])})")
            for finding in scores["classification_changes"]:
                print(f"  - {json.dumps(finding)}")
        for warning in scores["warnings"]:
            print(f"- {warning}")
    if report["skipped_files"]:
        print(f"\nSkipped files {json.dumps(report['skipped_files'])}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit metrics and diagnostic details as JSON.")
    parser.add_argument(
        "--with-llm", action="store_true",
        help="Opt in to model requests with only redacted evidence from the bundled synthetic corpus.",
    )
    args = parser.parse_args()
    report = run_benchmark(with_llm=args.with_llm)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
