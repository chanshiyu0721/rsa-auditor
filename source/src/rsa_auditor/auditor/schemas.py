"""Structured audit format shared by deterministic and optional model stages."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

CryptoRole = Literal[
    "key_exchange", "digital_signature", "asymmetric_encryption", "certificate", "tls_config", "unknown"
]
ProtocolBoundary = Literal[
    "internal_service", "public_tls_edge", "external_partner_api", "blockchain_or_wallet",
    "test_or_mock", "unknown"
]
RiskTier = Literal["P0", "P1", "P2", "P3"]
Action = Literal[
    "UpgradeRuntime", "RemovePinning", "AddCryptoAgility", "DualTrackMigration",
    "ProtocolLockedManualReview", "IgnoreTestOrMock"
]
AuditMode = Literal["Deterministic", "LLM-Audited", "LLM-Partial", "Deterministic-Fallback"]


class MigrationReference(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    title: str
    url: str
    source_version: str


class AuditedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    finding_id: str
    is_production_code: bool = Field(description="Observed production logic/configuration, not tests or mocks.")
    is_false_positive: bool = Field(description="The evidence is unrelated to cryptography, a comment, or a docstring.")
    crypto_role: CryptoRole
    protocol_boundary: ProtocolBoundary
    hndl_risk_tier: RiskTier
    recommended_action: Action
    rationale: str = Field(description="Evidence-based rationale, with confidentiality and signature trust distinguished.")
    migration_notes: str = Field(description="Human review only. State assumptions and interoperability checks.")
    references: list[MigrationReference] = Field(description="Applicable local index sources. Empty if unverified.")


class FastBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    findings: list[AuditedFinding]


class ChatDecision(BaseModel):
    """Only the model classifications the local policy can use."""

    model_config = ConfigDict(extra="forbid", strict=True)

    finding_id: str
    is_false_positive: bool
    crypto_role: CryptoRole
    protocol_boundary: ProtocolBoundary
    recommended_action: Action

    def apply_to(self, baseline: AuditedFinding) -> AuditedFinding:
        return baseline.model_copy(update=self.model_dump(exclude={"finding_id"}))


class ChatBatch(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    findings: list[ChatDecision]


class AuditResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    findings: list[AuditedFinding]
    mode: AuditMode
    redacted_count: int
    warnings: list[str]
