"""Cache validated model decisions without retaining prompts or model prose."""

import json
import os
import re
import stat
import tempfile
from pathlib import Path

from pydantic import BaseModel, ConfigDict, ValidationError

from .schemas import Action, AuditedFinding, CryptoRole, ProtocolBoundary, RiskTier


CACHE_FILENAME = "audit_cache.json"


class ModelDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    is_production_code: bool
    is_false_positive: bool
    crypto_role: CryptoRole
    protocol_boundary: ProtocolBoundary
    hndl_risk_tier: RiskTier
    recommended_action: Action

    @classmethod
    def capture(cls, finding: AuditedFinding) -> "ModelDecision":
        return cls.model_validate(finding.model_dump(include=set(cls.model_fields)))

    def as_finding(self, baseline: AuditedFinding) -> AuditedFinding:
        return baseline.model_copy(update=self.model_dump())


def _safe_entry(path: Path, *, directory: bool) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    return stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)


class AuditCache:
    def __init__(self, directory: Path | None):
        self.directory = directory
        self.records = self._read()
        self.pending: dict[str, ModelDecision] = {}

    def _read(self) -> dict[str, ModelDecision]:
        if self.directory is None or not _safe_entry(self.directory, directory=True):
            return {}
        path = self.directory / CACHE_FILENAME
        if not _safe_entry(path, directory=False):
            return {}
        try:
            with path.open(encoding="utf-8") as handle:
                # Bound the resource cost of loading an untrusted local cache.
                data = json.loads(handle.read(8_000_001))
        except (OSError, ValueError, RecursionError):
            return {}
        if not isinstance(data, dict):
            return {}
        result = {}
        for key, value in data.items():
            if re.fullmatch(r"[0-9a-f]{64}", key):
                try:
                    result[key] = ModelDecision.model_validate(value)
                except ValidationError:
                    continue
        return result

    def get(self, key: str, baseline: AuditedFinding) -> AuditedFinding | None:
        decision = self.pending.get(key) or self.records.get(key)
        return decision.as_finding(baseline) if decision is not None else None

    def add(self, key: str, finding: AuditedFinding) -> None:
        self.pending[key] = ModelDecision.capture(finding)

    def save(self) -> None:
        if self.directory is None or not self.pending:
            return
        self.directory.mkdir(parents=True, exist_ok=True)
        if not _safe_entry(self.directory, directory=True):
            raise OSError("Cache directory is not a regular directory")
        path = self.directory / CACHE_FILENAME
        if os.path.lexists(path) and not _safe_entry(path, directory=False):
            raise OSError("Cache entry is not a regular file")
        # Read again before replacing in case another run completed meanwhile.
        records = self._read() | self.pending
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.directory, prefix=".audit-", suffix=".tmp", delete=False
            ) as handle:
                temporary = Path(handle.name)
                json.dump({key: value.model_dump() for key, value in records.items()}, handle)
            temporary.replace(path)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
