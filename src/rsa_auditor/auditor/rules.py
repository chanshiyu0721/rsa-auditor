"""Give human review guidance derived from static facts and packaged sources."""

import re

from ..models import RawFinding
from ..pqc import is_pqc_algorithm
from .knowledge import exact_version, references_for
from .schemas import Action, AuditedFinding, CryptoRole, ProtocolBoundary, RiskTier

_PUBLIC_TLS = re.compile(
    r"\b(?:public[-_ ]tls|public[-_ ]edge|internet[-_ ]facing|0\.0\.0\.0:443)\b|公网|"
    r"listen\s+(?:\S+:)?443\s+ssl\b[\s\S]{0,600}?\bserver_name\s+\S+",
    re.IGNORECASE,
)
_LONG_LIVED = re.compile(r"\b(?:long[- ](?:term|lived) confidential data)\b|长期保密", re.IGNORECASE)
_WALLET = re.compile(r"wallet|blockchain|ethereum|bitcoin|\bweb3\b|\bdid\b|钱包|区块链", re.IGNORECASE)
_EXTERNAL = re.compile(r"\b(?:external partner|partner api|external verifier)\b|外部验签|第三方验签", re.IGNORECASE)
_INTERNAL = re.compile(r"\b(?:internal[-_ ]service|internal[-_ ]rpc|private[-_ ]network)\b|内部服务", re.IGNORECASE)
_CLASSICAL_PUBLIC = ("RSA", "ECDSA", "ECDH", "DSA", "EC-", "ED25519")
_SIGNING_SYMBOL = re.compile(r"\b(?:sign|signer|signing|signature|verify|verification|pss)\b|验签|签名")
_ENCRYPTION_SYMBOL = re.compile(
    r"\b(?:encrypt(?:ion|ed|ing|or)?|decrypt(?:ion|ed|ing|or)?|oaep|cipher\s*text)\b|公钥加密|解密|密文"
)
_KEY_EXCHANGE_SYMBOL = re.compile(
    r"\b(?:kex|ecdh|exchange|shared key|key agreement|x25519|dh|handshake)\b|密钥交换"
)
_PKCS1_V15 = re.compile(r"\bpkcs\s*1\s*v\s*1\s*5\b")
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_MODEL_INFERENCE = "此结论由模型辅助归类，待人工核实。"


def _role_suggested_by_evidence(
    finding: RawFinding, proposed_role: CryptoRole, context: str,
) -> CryptoRole | None:
    if finding.asset_type != "algorithm" or finding.usage_hint in {"hash", "private_key_present"}:
        return None

    # Split identifiers like computeSharedKey, do_handshake and key.encrypt into words.
    words = re.sub(r"[\W_]+", " ", _CAMEL_BOUNDARY.sub(" ", f"{finding.algorithm}\n{context}").casefold())
    if proposed_role == "key_exchange" and _KEY_EXCHANGE_SYMBOL.search(words):
        return proposed_role
    if proposed_role == "asymmetric_encryption" and _ENCRYPTION_SYMBOL.search(words):
        return proposed_role
    if proposed_role == "digital_signature":
        if _SIGNING_SYMBOL.search(words):
            return proposed_role
        # PKCS#1 v1.5 padding can be used for signatures or encryption. It can
        # support an advisory suggestion when local evidence does not indicate encryption.
        if _PKCS1_V15.search(words) and not _ENCRYPTION_SYMBOL.search(words):
            return proposed_role
    return None


def describe_role(finding: RawFinding) -> CryptoRole:
    if finding.asset_type == "certificate":
        return "certificate"
    if finding.usage_hint in {"signature", "sign", "verify", "digital_signature"}:
        return "digital_signature"
    if finding.usage_hint in {"asymmetric_encryption", "encryption", "decryption"}:
        return "asymmetric_encryption"
    if finding.usage_hint in {"tls_curve_pinning", "key_exchange", "key_agreement"}:
        return "key_exchange"
    if finding.usage_hint.startswith("tls_") or finding.asset_type == "protocol":
        return "tls_config"
    return "unknown"


def _decision_text(
    finding: RawFinding, role: CryptoRole, boundary: ProtocolBoundary, action: Action, *,
    false_positive: bool = False, inferred: bool = False,
) -> tuple[str, str]:
    if false_positive:
        rationale = "辅助审计将低置信度命中标为疑似误报。原始静态证据保留，待人工复核。"
        return f"{rationale} {_MODEL_INFERENCE}" if inferred else rationale, "先核查命中位置及符号用途。"
    if boundary == "test_or_mock":
        return "文件路径属于测试、示例或 Mock。静态命中保留在清单中。", "确认生产构建和配置未引用此资产。"

    if is_pqc_algorithm(finding.algorithm):
        rationale = "静态证据出现标准化后量子或混合算法标识，实际部署能力仍需确认。"
        notes = "人工核对精确算法参数、库和运行时兼容性，以及对端实际使用和回退行为。"
    elif action == "ProtocolLockedManualReview":
        rationale = (
            "静态证据显示 secp256k1 与钱包、交易签名或外部验签协议有关。签名信任与协议兼容性需要共同核对。"
            if boundary in {"external_partner_api", "blockchain_or_wallet"}
            else "发现 secp256k1，静态证据不足以确认其用途或外部协议边界。"
        )
        notes = "核对协议约束、交易或签名编码、公钥格式与外部验签方。由协议维护方评估迁移路线。"
    elif action == "RemovePinning":
        exposure = (
            "存在公网边缘的静态线索，实际暴露范围待验证。"
            if boundary == "public_tls_edge"
            else "实际部署暴露面及数据保密期限待验证。"
        )
        rationale = "静态配置固定了传统 TLS 曲线。密钥建立可能涉及先收集、后解密的保密风险。" + exposure
        notes = (
            "人工核对 TLS 1.3、运行时和实际 TLS 库版本、终止点、对端支持、组配置与回退行为。"
            "在满足条件时评估 X25519MLKEM768 混合组，并记录互操作测试结果。"
        )
    elif role == "key_exchange":
        rationale = "密钥交换用于建立会话密钥。按数据保密期限和暴露面评估 HNDL 风险。"
        notes = "确认协议和实际协商结果，由团队评估兼容的后量子或混合密钥建立方式。"
    elif role == "tls_config":
        rationale = "本地配置约束了 TLS 协议版本或套件，静态配置不能证明实际协商结果。"
        notes = "核对运行时、TLS 终止点和对端兼容性。仅允许 TLS 1.2 的配置需评估 TLS 1.3 迁移条件。"
    elif role == "digital_signature":
        rationale = "签名风险主要涉及身份真实性、签名完整性与验签方兼容性。"
        notes = (
            "可将 ML-DSA 列为签名候选。先核对签发方、验签方、签名及公钥编码、库/API 支持、"
            "证书链和 JWT、HTTP 头、数据库字段的尺寸限制。"
        )
    elif role == "asymmetric_encryption":
        rationale = "发现公钥加密用途。按密文保密期限及获取难度评估 HNDL。"
        notes = "确认封装结构和对端，再评估标准化密钥封装与认证加密组合的互操作性。"
    elif role == "certificate":
        rationale = "本地 X.509 证据支持主体公钥和签发签名的独立评估。静态证书不能证明上线或信任状态。"
        notes = "人工确认实际证书链、签发策略、有效期及客户端信任范围。签名或证书迁移须验证信任链和验签方。"
    elif finding.usage_hint == "private_key_present":
        rationale = "发现可能包含私钥的本地文件或 PEM 块，仅记录风险元数据。"
        notes = "人工确认资产所有者、生成用途、访问控制及实际密钥管理方式。"
    else:
        rationale = "仅凭静态命中不能确认是否用于密钥建立、加密、签名或验签。"
        notes = "追踪调用和配置来源，确认密码用途、数据生命周期及协议兼容性，再评估密码敏捷性。"

    references = references_for(finding, role)
    if exact_version(finding.library_version) is None:
        notes += " 库或运行时的确切版本未知或未锁定，需人工核实。"
    elif not references:
        notes += " 本地资料索引无可确认的用途与版本匹配条目，需人工核实。"
    elif finding.library == "crypto/tls":
        notes += " Go 模块版本为静态声明，需核对实际构建和部署使用的工具链。"
    if inferred:
        rationale += f" {_MODEL_INFERENCE}"
    return rationale, notes


def _local_classification(
    finding: RawFinding, role: CryptoRole, context: str,
) -> tuple[CryptoRole, ProtocolBoundary, Action, RiskTier]:
    algorithm = finding.algorithm.upper()
    severity: RiskTier = "P2"
    action: Action = "AddCryptoAgility"
    boundary: ProtocolBoundary = "unknown"
    if role in {"key_exchange", "tls_config"} and _PUBLIC_TLS.search(context):
        boundary = "public_tls_edge"
    elif _EXTERNAL.search(context):
        boundary = "external_partner_api"
    elif _INTERNAL.search(context):
        boundary = "internal_service"

    if finding.is_test_path:
        boundary, action, severity = "test_or_mock", "IgnoreTestOrMock", "P3"
    elif is_pqc_algorithm(algorithm):
        # Record the candidate without classifying already hybrid TLS as a classical pin.
        severity = "P2"
    elif "SECP256K1" in algorithm:
        if _WALLET.search(context):
            boundary = "blockchain_or_wallet"
        if (role == "unknown" and boundary == "blockchain_or_wallet") or (
            role == "unknown" and "ECDSA" in algorithm
        ):
            role = "digital_signature"
        action, severity = "ProtocolLockedManualReview", "P1" if boundary == "external_partner_api" else "P2"
    elif finding.usage_hint == "tls_curve_pinning":
        action = "RemovePinning"
        severity = "P0" if boundary == "public_tls_edge" or _LONG_LIVED.search(context) else "P1"
    elif role == "key_exchange":
        severity = "P0" if boundary == "public_tls_edge" or _LONG_LIVED.search(context) else "P1"
    elif role == "tls_config":
        action = "UpgradeRuntime"
        severity = "P0" if boundary == "public_tls_edge" and algorithm in {"TLS-1.0", "TLS-1.1"} else "P1"
    elif role == "certificate" or finding.usage_hint == "private_key_present":
        severity = "P1"
    elif role == "asymmetric_encryption":
        severity = "P1"
    elif role == "unknown" and algorithm.startswith(_CLASSICAL_PUBLIC):
        # A key generation call gives an asset but does not establish the role.
        severity = "P1"
    elif role == "digital_signature" and boundary == "external_partner_api":
        severity = "P1"

    return role, boundary, action, severity


def rule_audit(finding: RawFinding, *, context: str) -> AuditedFinding:
    role, boundary, action, severity = _local_classification(finding, describe_role(finding), context)
    rationale, notes = _decision_text(finding, role, boundary, action)
    return AuditedFinding(
        finding_id=finding.finding_id,
        is_production_code=not finding.is_test_path,
        is_false_positive=False,
        crypto_role=role,
        protocol_boundary=boundary,
        hndl_risk_tier=severity,
        recommended_action=action,
        rationale=rationale,
        migration_notes=notes,
        references=[] if finding.is_test_path else references_for(finding, role),
    )


def apply_model(
    finding: RawFinding, baseline: AuditedFinding, suggested: AuditedFinding, *, context: str
) -> AuditedFinding:
    """Accept constrained classifications. Never persist model-derived prose or citations."""
    if baseline.recommended_action in {"IgnoreTestOrMock", "ProtocolLockedManualReview", "RemovePinning"}:
        return baseline

    if finding.confidence == "low" and suggested.is_false_positive and baseline.crypto_role == "unknown":
        rationale, notes = _decision_text(
            finding, "unknown", "unknown", "IgnoreTestOrMock", false_positive=True, inferred=True
        )
        return baseline.model_copy(update={
            "is_production_code": False,
            "is_false_positive": True,
            "hndl_risk_tier": "P3",
            "recommended_action": "IgnoreTestOrMock",
            "rationale": rationale,
            "migration_notes": notes,
            "references": [],
        })

    inferred_role = None
    if baseline.crypto_role == "unknown":
        inferred_role = _role_suggested_by_evidence(finding, suggested.crypto_role, context)

    role, boundary, action, severity = (
        _local_classification(finding, inferred_role, context) if inferred_role is not None else
        (baseline.crypto_role, baseline.protocol_boundary, baseline.recommended_action, baseline.hndl_risk_tier)
    )
    inferred_boundary = (
        boundary == "unknown"
        and suggested.protocol_boundary in {"internal_service", "external_partner_api"}
        and baseline.crypto_role not in {"unknown", "certificate"}
    )
    if inferred_boundary:
        boundary = suggested.protocol_boundary
    inferred_agility = (
        baseline.crypto_role == "digital_signature"
        and not is_pqc_algorithm(finding.algorithm)
        and suggested.recommended_action == "DualTrackMigration"
        and boundary != "external_partner_api"
    )
    if not inferred_role and not inferred_agility and not inferred_boundary:
        return baseline

    if inferred_agility:
        action = "DualTrackMigration"
    rationale, notes = _decision_text(finding, role, boundary, action, inferred=True)
    if inferred_boundary:
        rationale += " 协议边界由模型辅助判读，未经部署核验。"
    if inferred_agility:
        notes += " 可评估兼容性允许时分阶段保留既有验签路径。"
    return baseline.model_copy(update={
        "crypto_role": role,
        "protocol_boundary": boundary,
        "hndl_risk_tier": severity,
        "recommended_action": action,
        "rationale": rationale,
        "migration_notes": notes,
        "references": references_for(finding, role),
    })
