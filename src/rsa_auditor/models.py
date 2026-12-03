"""Data shared by deterministic scanners, CBOM generation, and audit."""

import hashlib
import json
from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


AssetType = Literal["algorithm", "certificate", "protocol", "related-crypto-material"]
Confidence = Literal["high", "medium", "low"]
LineNumber = Annotated[int, Field(ge=1)]
Fingerprint = Annotated[str, Field(pattern=r"^[0-9a-f]{16}$")]


class CertificateDetails(BaseModel):
    """Public certificate metadata. A private key is never loaded into this model."""

    model_config = ConfigDict(extra="forbid")

    subject_name: str
    issuer_name: str
    not_valid_before: datetime
    not_valid_after: datetime
    signature_algorithm: str
    signature_oid: str
    public_key_algorithm: str
    fingerprint_sha256: str | None = None


class RawFinding(BaseModel):
    """In-memory scan evidence. Raw source fields must not be serialized to artifacts."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(pattern=r"^[0-9a-f]{16}$")
    fingerprint: Fingerprint | None = None
    scanner: str
    language: str
    file_path: str
    start_line: LineNumber
    end_line: LineNumber
    symbol_name: str
    asset_type: AssetType
    algorithm: str
    key_size: Annotated[int, Field(gt=0)] | None = None
    curve: str | None = None
    usage_hint: str
    code_snippet: str = Field(repr=False)
    enclosing_context: str = Field(repr=False)
    is_test_path: bool
    library: str | None = None
    library_version: str | None = None
    confidence: Confidence
    certificate: CertificateDetails | None = None

    @field_validator("file_path")
    @classmethod
    def relative_posix_path(cls, value: str) -> str:
        normalized = value.replace("\\", "/")
        path = PurePosixPath(normalized)
        if (path.is_absolute() or PureWindowsPath(normalized).drive
                or ".." in path.parts or not path.parts):
            raise ValueError("file_path must be relative to the scanned repository")
        return path.as_posix()

    @model_validator(mode="after")
    def ordered_locations(self) -> Self:
        if self.end_line < self.start_line:
            raise ValueError("end_line must not precede start_line")
        return self

    @classmethod
    def from_evidence(cls, **evidence: object) -> Self:
        relative_path = cls.relative_posix_path(str(evidence["file_path"]))
        identity = (
            relative_path, evidence["start_line"], evidence["algorithm"], evidence["symbol_name"],
        )
        digest = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode("utf-8"))
        return cls.model_validate({
            **evidence, "file_path": relative_path, "finding_id": digest.hexdigest()[:16],
        })


class DependencyEvidence(BaseModel):
    """A version declaration, independent of evidence of actual cryptographic use."""

    model_config = ConfigDict(extra="forbid")

    file_path: str
    start_line: LineNumber
    library: str
    version: str | None = None
    definition: str


class ScanSummary(BaseModel):
    """Coverage and local diagnostic information collected by the scan."""

    model_config = ConfigDict(extra="forbid")

    target_name: str
    files_discovered: int = Field(default=0, ge=0)
    files_scanned: int = Field(default=0, ge=0)
    files_skipped: int = Field(default=0, ge=0)
    skipped_files: list[str] = Field(default_factory=list)
    unreadable_directories: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    semgrep_skipped: bool = True
    parser_modes: dict[str, int] = Field(default_factory=dict)
    dependencies: list[DependencyEvidence] = Field(default_factory=list)
