"""Local waiver policy. A waiver changes gating, not the underlying finding."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
from typing import TYPE_CHECKING

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
import yaml

from ..security.redactor import redact_text

if TYPE_CHECKING:
    from ..reporting.markdown_report import AuditDocument, ReportFinding


_MAX_BYTES = 256 * 1024
_MAX_ENTRIES = 1_000
_MAX_NODES = 16_000
_MAX_DEPTH = 8
_ALLOWED_FIELDS = {"finding_id", "fingerprint", "file_path", "algorithm", "reason", "owner", "expires"}
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_FINGERPRINT = re.compile(r"[0-9a-f]{16}")
_URI_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def utc_today() -> date:
    return datetime.now(timezone.utc).date()


def expiry_warning(count: int) -> str:
    return f"{count} 条发现的豁免已过期，需重新评审。"


def _public_note(value: str) -> str:
    clean = "".join(char for char in value if char.isprintable() or char.isspace())
    return " ".join(redact_text(clean).text.split())


class WaiverAnnotation(BaseModel):
    """Safe annotation recorded with a particular audit result."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    reason: str = Field(max_length=2048)
    owner: str = Field(max_length=256)
    expires: str
    active: bool

    @field_validator("reason", "owner")
    @classmethod
    def public_note(cls, value: str) -> str:
        clean = _public_note(value)
        if not clean:
            raise ValueError("waiver owner and reason must be nonempty text")
        return clean

    @field_validator("expires")
    @classmethod
    def calendar_date(cls, value: str) -> str:
        if not _DATE.fullmatch(value):
            raise ValueError("waiver expiry must be a date in YYYY-MM-DD format")
        try:
            date.fromisoformat(value)
        except ValueError:
            raise ValueError("waiver expiry must be a valid calendar date") from None
        return value

    def on(self, today: date) -> WaiverAnnotation:
        return self.model_copy(update={"active": today <= date.fromisoformat(self.expires)})


@dataclass(frozen=True, slots=True)
class WaiverSet:
    by_id: dict[str, WaiverAnnotation]
    by_occurrence: dict[tuple[str, str], WaiverAnnotation]
    by_fingerprint: dict[str, WaiverAnnotation] = field(default_factory=dict)

    def match(
        self,
        *,
        finding_id: str | None,
        file_path: str | None,
        algorithm: str,
        today: date,
        fingerprint: str | None = None,
    ) -> WaiverAnnotation | None:
        entry = self.by_fingerprint.get(fingerprint) if fingerprint is not None else None
        if entry is None and finding_id is not None:
            entry = self.by_id.get(finding_id)
        if entry is None and file_path is not None:
            entry = self.by_occurrence.get((file_path, algorithm))
        return entry.on(today) if entry is not None else None


class _PolicyLoader(yaml.SafeLoader):
    # Keep the exact written date until the calendar validator checks it.
    yaml_implicit_resolvers = {
        initial: [resolver for resolver in resolvers if resolver[0] != "tag:yaml.org,2002:timestamp"]
        for initial, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
    }

    def __init__(self, stream: str):
        super().__init__(stream)
        self.depth = 0
        self.node_count = 0

    def compose_node(self, parent, index):
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None or getattr(event, "tag", None) is not None:
            raise ValueError("waiver YAML cannot contain anchors, aliases, or explicit tags")
        self.depth += 1
        self.node_count += 1
        if self.depth > _MAX_DEPTH or self.node_count > _MAX_NODES:
            raise ValueError("waiver YAML is too deeply nested or has too many nodes")
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            if key_node.tag != "tag:yaml.org,2002:str":
                raise ValueError("waiver YAML mapping keys must be plain strings")
            key = self.construct_object(key_node, deep=deep)
            if key in result:
                raise ValueError("waiver YAML contains a duplicate field")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def _selector_text(value: object) -> bool:
    return (
        isinstance(value, str) and 0 < len(value) <= 1024 and value == value.strip()
        and value.isprintable() and redact_text(value).text == value
    )


def _relative_path(value: str) -> bool:
    path = PurePosixPath(value)
    return bool(
        path.parts and "\\" not in value and ".." not in path.parts
        and not path.is_absolute() and not PureWindowsPath(value).drive
        and not _URI_SCHEME.match(value) and value == path.as_posix()
    )


def read_waivers(path: Path) -> WaiverSet:
    """Read one bounded, offline YAML policy with exact occurrence selectors."""
    if not path.is_file():
        raise ValueError("waiver policy must be a local YAML file")
    with path.open("rb") as handle:
        content = handle.read(_MAX_BYTES + 1)
    if len(content) > _MAX_BYTES:
        raise ValueError("waiver YAML exceeds the size limit")
    try:
        policy = yaml.load(content.decode("utf-8-sig"), Loader=_PolicyLoader)
    except (UnicodeDecodeError, yaml.YAMLError, RecursionError):
        raise ValueError("waiver policy is not a valid UTF-8 YAML document") from None
    if isinstance(policy, dict) and policy.keys() == {"waivers"}:
        policy = policy["waivers"]
    if not isinstance(policy, list):
        raise ValueError("waiver policy must contain a waivers list")
    if len(policy) > _MAX_ENTRIES:
        raise ValueError("waiver policy has too many entries")

    by_id: dict[str, WaiverAnnotation] = {}
    by_occurrence: dict[tuple[str, str], WaiverAnnotation] = {}
    by_fingerprint: dict[str, WaiverAnnotation] = {}
    for number, entry in enumerate(policy, 1):
        error = f"waiver entry {number}"
        if not isinstance(entry, dict) or entry.keys() - _ALLOWED_FIELDS:
            raise ValueError(f"{error} has an invalid shape or unknown field")
        try:
            annotation = WaiverAnnotation(
                reason=entry.get("reason"), owner=entry.get("owner"), expires=entry.get("expires"), active=False,
            )
        except ValidationError:
            raise ValueError(f"{error} requires owner, reason and an expiry in YYYY-MM-DD format") from None

        if "fingerprint" in entry:
            value = entry["fingerprint"]
            if {"finding_id", "file_path", "algorithm"} & entry.keys():
                raise ValueError(f"{error} must use exactly one finding selector")
            if not isinstance(value, str) or not _FINGERPRINT.fullmatch(value):
                raise ValueError(f"{error} requires a fingerprint with 16 lowercase hexadecimal digits")
            if value in by_fingerprint:
                raise ValueError(f"{error} duplicates an earlier fingerprint selector")
            by_fingerprint[value] = annotation
        elif "finding_id" in entry:
            finding_id = entry["finding_id"]
            if {"file_path", "algorithm"} & entry.keys() or not _selector_text(finding_id):
                raise ValueError(f"{error} must use exactly one finding selector")
            if finding_id in by_id:
                raise ValueError(f"{error} duplicates an earlier finding selector")
            by_id[finding_id] = annotation
        else:
            location, algorithm = entry.get("file_path"), entry.get("algorithm")
            if not (_selector_text(location) and _relative_path(location) and _selector_text(algorithm)):
                raise ValueError(f"{error} requires an exact relative file_path and algorithm")
            key = (location, algorithm)
            if key in by_occurrence:
                raise ValueError(f"{error} duplicates an earlier occurrence selector")
            by_occurrence[key] = annotation
    return WaiverSet(by_id, by_occurrence, by_fingerprint)


def apply_waivers(
    document: AuditDocument, waivers: WaiverSet, *, today: date | None = None,
) -> AuditDocument:
    """Attach status to findings without changing their original audit decisions."""
    as_of = today if today is not None else utc_today()
    findings = []
    for item in document.findings:
        annotation = waivers.match(
            finding_id=item.finding_id,
            file_path=item.evidence.file_path,
            algorithm=item.evidence.algorithm,
            today=as_of,
            fingerprint=item.evidence.fingerprint,
        )
        findings.append(item.model_copy(update={"waiver": annotation}))
    previous_expired = sum(item.waiver is not None and not item.waiver.active for item in document.findings)
    expired = sum(item.waiver is not None and not item.waiver.active for item in findings)
    warnings = [warning for warning in document.warnings if warning != expiry_warning(previous_expired)]
    if expired:
        warnings.append(expiry_warning(expired))
    return document.model_copy(update={"findings": findings, "warnings": warnings})


def is_waived(finding: ReportFinding) -> bool:
    return finding.waiver is not None and finding.waiver.active

