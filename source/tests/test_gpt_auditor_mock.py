import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

from pydantic import SecretStr
import pytest
from typer.testing import CliRunner

from rsa_auditor.auditor.gpt_auditor import audit_findings
from rsa_auditor.auditor.schemas import AuditedFinding, FastBatch
from rsa_auditor.config import Settings
from rsa_auditor.models import RawFinding


def _finding(index=1, **overrides):
    data = dict(
        scanner="python_ast",
        language="python",
        file_path=f"services/handler{index}.py",
        start_line=index,
        end_line=index,
        symbol_name="rsa.generate_private_key",
        asset_type="algorithm",
        algorithm="RSA-2048",
        key_size=2048,
        usage_hint="key_generation",
        confidence="high",
        code_snippet="rsa.generate_private_key(key_size=2048)",
        enclosing_context="def signer():",
        is_test_path=False,
        library="cryptography",
        library_version="45.0.3",
    )
    data.update(overrides)
    return RawFinding.from_evidence(**data)


def _settings():
    return Settings(openai_api_key=SecretStr("synthetic-test-value"), fast_model="fast-test", deep_model="deep-test")


def _decision(finding_id, **overrides):
    data = {
        "finding_id": finding_id,
        "is_production_code": True,
        "is_false_positive": False,
        "crypto_role": "digital_signature",
        "protocol_boundary": "unknown",
        "hndl_risk_tier": "P2",
        "recommended_action": "DualTrackMigration",
        "rationale": "arbitrary provider prose must not be used",
        "migration_notes": "arbitrary provider prose must not be used",
        "references": [{"title": "unverified link", "url": "https://invalid.example/", "source_version": "0"}],
    }
    data.update(overrides)
    return data


class MockClient:
    def __init__(self, transform=None):
        self.responses = self
        self.calls = []
        self.transform = transform

    def parse(self, *, model, input, text_format, store, max_output_tokens):
        assert store is False
        assert max_output_tokens > 0
        assert [item["role"] for item in input] == ["system", "user"]
        assert "untrusted" in input[0]["content"]
        body = json.loads(input[1]["content"])
        self.calls.append((model, text_format, body))
        candidates = body if text_format is FastBatch else [body]
        decisions = [_decision(candidate["finding_id"]) for candidate in candidates]
        if self.transform:
            decisions = self.transform(model, candidates, decisions)
        output = {"findings": decisions} if text_format is FastBatch else decisions[0]
        # Exercise the same strict schema even though the provider is mocked.
        return SimpleNamespace(status="completed", output_parsed=text_format.model_validate(output))


def test_default_offline_uses_no_model_even_when_configured(tmp_path):
    mock = MockClient()
    scan = [
        _finding(1, algorithm="ECDSA-secp256k1", file_path="crypto/wallet.py", usage_hint="signature"),
        _finding(
            2, language="go", file_path="go/service.go", library="crypto/tls",
            library_version="1.21", algorithm="ECDH-P256", usage_hint="tls_curve_pinning",
            enclosing_context="public TLS edge",
        ),
        _finding(3, is_test_path=True),
        _finding(4, usage_hint="signature", library_version=">=45.0"),
    ]

    result = audit_findings(scan, _settings(), cache_dir=tmp_path / "cache", client=mock)
    assert result.mode == "Deterministic"
    assert mock.calls == []
    assert not (tmp_path / "cache").exists()
    assert [item.recommended_action for item in result.findings[:3]] == [
        "ProtocolLockedManualReview", "RemovePinning", "IgnoreTestOrMock",
    ]
    assert result.findings[0].protocol_boundary == "blockchain_or_wallet"
    assert result.findings[1].hndl_risk_tier == "P0"
    assert "X25519MLKEM768" in result.findings[1].migration_notes
    assert "HNDL" in result.findings[1].rationale or "先收集、后解密" in result.findings[1].rationale
    assert result.findings[2].hndl_risk_tier == "P3"
    assert "ML-DSA" in result.findings[3].migration_notes
    assert result.findings[3].references == []
    assert "确切版本未知" in result.findings[3].migration_notes
    assert any(ref.source_version == "1.24 (upgrade candidate)" for ref in result.findings[1].references)


def test_fast_batches_deep_learning_sources_and_cache(tmp_path):
    def rewrite(model, candidates, decisions):
        if model == "fast-test":
            decisions[0]["is_false_positive"] = True
        return decisions

    fake = MockClient(rewrite)
    cache = tmp_path / "cache"
    synthetic_secret = "synthetic-do-not-share-on-request"
    scan = [
        _finding(index, confidence="low", is_test_path=True)
        for index in range(1, 12)
    ] + [_finding(
        12,
        code_snippet=f'passwd = "{synthetic_secret}"\nsign(rsa_private)',
        file_path="sensitive-code/project.py",
    )]

    result = audit_findings(scan, _settings(), use_llm=True, cache_dir=cache, client=fake)
    assert result.mode == "LLM-Audited"
    assert [call[:2] for call in fake.calls] == [
        ("fast-test", FastBatch), ("fast-test", FastBatch), ("deep-test", AuditedFinding),
    ]
    assert [len(call[2]) for call in fake.calls[:2]] == [10, 1]
    assert all(item.hndl_risk_tier == "P3" and not item.is_false_positive for item in result.findings[:11])
    assert result.findings[-1].crypto_role == "digital_signature"
    assert result.redacted_count == 1
    assert "REDACTED_SECRET" in fake.calls[-1][2]["code_snippet"]
    assert synthetic_secret not in repr(fake.calls)
    assert "sensitive-code/project.py" not in repr(fake.calls)
    assert all(
        ref.url.startswith("https://csrc.nist.gov/") for ref in result.findings[-1].references
    ) and result.findings[-1].references
    cached = (cache / "audit_cache.json").read_text(encoding="utf-8")
    assert "invalid.example" not in cached
    assert "arbitrary provider prose" not in cached
    assert synthetic_secret not in result.model_dump_json()
    assert "code_snippet" not in cached
    assert "enclosing_context" not in cached

    replay = MockClient()
    second = audit_findings(scan, _settings(), use_llm=True, cache_dir=cache, client=replay)
    assert second == result
    assert replay.calls == []
    changed = scan[:-1] + [_finding(12, code_snippet="sign(rsa_other)")]
    refreshed = audit_findings(changed, _settings(), use_llm=True, cache_dir=cache, client=replay)
    assert refreshed.mode == "LLM-Audited"
    assert [call[0] for call in replay.calls] == ["deep-test"]


def test_fast_discards_confirmed_low_confidence_false_positive():
    def mark_false_positive(model, candidates, decisions):
        assert model == "fast-test"
        decisions[0]["is_false_positive"] = True
        return decisions

    mock = MockClient(mark_false_positive)
    raw = _finding(confidence="low")
    result = audit_findings([raw], _settings(), use_llm=True, client=mock)

    assert result.mode == "LLM-Audited"
    assert len(mock.calls) == 1
    assert result.findings[0].finding_id == raw.finding_id
    assert result.findings[0].is_false_positive
    assert "由模型辅助归类，待人工核实" in result.findings[0].rationale
    assert result.findings[0].recommended_action == "IgnoreTestOrMock"


def test_model_cannot_override_hard_locked_protocol_or_pinning():
    scan = [
        _finding(1, algorithm="ECDSA-secp256k1", file_path="wallet/backend.py"),
        _finding(2, algorithm="ECDH-P256", usage_hint="tls_curve_pinning", enclosing_context="public TLS"),
    ]
    result = audit_findings(scan, _settings(), use_llm=True, client=MockClient())
    assert result.mode == "LLM-Audited"
    assert [entry.recommended_action for entry in result.findings] == [
        "ProtocolLockedManualReview", "RemovePinning",
    ]
    assert result.findings[1].crypto_role == "key_exchange"
    assert result.findings[1].hndl_risk_tier == "P0"


@pytest.mark.parametrize("failure", ["api", "wrong-id", "invalid-structure", "incomplete"])
def test_model_failures_fall_back_without_disclosing_request_or_exception(failure, tmp_path: Path):
    def fail(_model, _candidates, decisions):
        if failure == "api":
            raise TimeoutError("opaque-provider-error")
        if failure == "wrong-id":
            decisions[0]["finding_id"] = "bad-id"
        if failure == "invalid-structure":
            decisions[0]["hndl_risk_tier"] = "P100"
        return decisions

    mock = MockClient(fail)
    if failure == "incomplete":
        mock.parse = lambda **kwargs: SimpleNamespace(status="incomplete", output_parsed=None)

    scan = [_finding()]
    result = audit_findings(scan, _settings(), use_llm=True, cache_dir=tmp_path / "cache", client=mock)
    assert result.mode == "Deterministic-Fallback"
    assert result.findings == audit_findings(scan, Settings()).findings
    assert result.warnings
    assert "opaque-provider-error" not in result.model_dump_json()
    assert not (tmp_path / "cache").exists()


def test_missing_key_uses_fallback():
    mock = MockClient()
    result = audit_findings([_finding()], Settings(), use_llm=True, client=mock)
    assert result.mode == "Deterministic-Fallback"
    assert "OPENAI_API_KEY" in result.warnings[0]
    assert mock.calls == []


def test_hybrid_inventory_and_advisory_protocol_inference():
    hybrid = _finding(
        1, algorithm="X25519MLKEM768", usage_hint="key_exchange", enclosing_context="public TLS edge",
    )
    signature = _finding(2, usage_hint="signature")

    def suggest_boundary(_model, _candidates, decisions):
        decisions[0]["protocol_boundary"] = "internal_service"
        return decisions

    result = audit_findings([hybrid, signature], _settings(), use_llm=True, client=MockClient(suggest_boundary))
    assert result.findings[0].recommended_action == "AddCryptoAgility"
    assert result.findings[0].hndl_risk_tier == "P2"
    assert result.findings[0].protocol_boundary == "public_tls_edge"
    assert result.findings[1].protocol_boundary == "internal_service"
    assert "未经部署核验" in result.findings[1].rationale
    assert "由模型辅助归类，待人工核实" in result.findings[1].rationale


_COMPACT_CHAT_FIELDS = {
    "finding_id", "is_false_positive", "crypto_role", "protocol_boundary", "recommended_action",
}


class MockChatClient:
    def __init__(self, *, transform=None, fenced=False, compact=False):
        self.chat = SimpleNamespace(completions=self)
        self.calls = []
        self.options = []
        self.system_prompts = []
        self.transform = transform
        self.fenced = fenced
        self.compact = compact

    def create(self, *, model, messages, response_format, **options):
        assert response_format == {"type": "json_object"}
        assert [message["role"] for message in messages] == ["system", "user"]
        assert "untrusted" in messages[0]["content"].lower()
        assert "finding_id" in messages[0]["content"]
        assert "tools" not in options
        body = json.loads(messages[1]["content"])
        self.calls.append((model, body))
        self.options.append(options)
        self.system_prompts.append(messages[0]["content"])
        candidates = body if isinstance(body, list) else [body]
        decisions = [_decision(candidate["finding_id"]) for candidate in candidates]
        if self.compact:
            decisions = [{key: value for key, value in row.items() if key in _COMPACT_CHAT_FIELDS}
                         for row in decisions]
        output = {"findings": decisions} if isinstance(body, list) else decisions[0]
        content = json.dumps(output)
        if self.fenced:
            content = "```json\n" + content + "\n```"
        response = SimpleNamespace(
            choices=[SimpleNamespace(
                finish_reason="stop",
                message=SimpleNamespace(content=content, refusal=None),
            )],
        )
        return self.transform(response, output) if self.transform is not None else response


def _deepseek_settings(**overrides):
    return Settings(**({
        "openai_api_key": SecretStr("synthetic-deepseek-key"),
        "openai_base_url": "https://api.deepseek.com",
        "fast_model": "deepseek-flash",
        "deep_model": "deepseek-v4-pro",
    } | overrides))


@pytest.mark.parametrize(
    "fenced, compact", [(False, True), (True, True), (False, False)],
    ids=["compact-json", "fenced-compact-json", "legacy-json"],
)
def test_deepseek_auto_uses_chat_for_fast_batches_and_deep_schema(tmp_path, fenced, compact):
    def inject_ignored_legacy_values(response, output):
        if isinstance(output, dict) and "finding_id" in output:
            response.choices[0].message.content = json.dumps(
                output | {"is_production_code": False, "hndl_risk_tier": "P0"},
            )
        return response

    fake = MockChatClient(
        fenced=fenced, compact=compact, transform=None if compact else inject_ignored_legacy_values,
    )
    synthetic_secret = "synthetic-private-value-018736"
    source = [
        _finding(index, confidence="low", is_test_path=True)
        for index in range(1, 12)
    ] + [_finding(
        12, file_path="sensitive-code/project.py",
        code_snippet=f'api_key = "{synthetic_secret}"\nkey.sign(payload)',
    )]

    result = audit_findings(
        source, _deepseek_settings(), use_llm=True, cache_dir=tmp_path / "cache", client=fake,
    )
    assert result.mode == "LLM-Audited"
    assert [model for model, _ in fake.calls] == ["deepseek-flash", "deepseek-flash", "deepseek-v4-pro"]
    assert [len(body) for _, body in fake.calls[:2]] == [10, 1]
    for prompt in fake.system_prompts:
        assert all(f'"{name}":' in prompt for name in _COMPACT_CHAT_FIELDS)
        omitted = ("is_production_code", "hndl_risk_tier", "rationale", "migration_notes", "references")
        assert all(f'"{name}":' not in prompt for name in omitted)
    for options in fake.options[:2]:
        assert options["extra_body"] == {"thinking": {"type": "disabled"}}
        assert "reasoning_effort" not in options
    assert fake.options[-1]["reasoning_effort"] == "low"
    assert "thinking" not in fake.options[-1].get("extra_body", {})
    assert [item.finding_id for item in result.findings] == [item.finding_id for item in source]
    assert all(item.recommended_action == "IgnoreTestOrMock" for item in result.findings[:-1])
    assert result.findings[-1].crypto_role == "digital_signature"
    assert result.findings[-1].is_production_code
    assert result.findings[-1].hndl_risk_tier == "P2"
    assert result.redacted_count == 1
    assert "[REDACTED_SECRET]" in fake.calls[-1][1]["code_snippet"]
    assert synthetic_secret not in repr(fake.calls)
    assert "sensitive-code/project.py" not in repr(fake.calls)
    assert result.findings[-1].references
    assert all(ref.url.startswith("https://csrc.nist.gov/") for ref in result.findings[-1].references)
    cache_text = (tmp_path / "cache" / "audit_cache.json").read_text(encoding="utf-8")
    assert '"hndl_risk_tier": "P0"' not in cache_text
    persisted = result.model_dump_json() + cache_text
    for withheld in (synthetic_secret, "invalid.example", "arbitrary provider prose", "code_snippet"):
        assert withheld not in persisted


@pytest.mark.parametrize(
    "failure",
    ["invalid-json", "mixed-prose", "invalid-enum", "coerced-bool", "extra-field", "wrong-id",
     "missing-content", "truncated", "refusal", "no-choices", "non-stop", "tool-call", "api"],
)
def test_invalid_chat_audit_falls_back_without_leaking_content(failure, tmp_path):
    secret_provider_text = "opaque-provider-secret"
    candidate = _finding()

    def transform(response, output):
        if failure == "api":
            raise TimeoutError(secret_provider_text)
        choice = response.choices[0]
        if failure == "invalid-json":
            choice.message.content = '{"key": "' + secret_provider_text
        elif failure == "mixed-prose":
            choice.message.content = f"{secret_provider_text}\n{choice.message.content}"
        elif failure == "invalid-enum":
            choice.message.content = json.dumps(output | {"recommended_action": secret_provider_text})
        elif failure == "coerced-bool":
            choice.message.content = json.dumps(output | {"is_false_positive": "true"})
        elif failure == "extra-field":
            choice.message.content = json.dumps(output | {"notes": secret_provider_text})
        elif failure == "wrong-id":
            choice.message.content = json.dumps(output | {"finding_id": "unexpected"})
        elif failure == "missing-content":
            choice.message.content = None
            choice.message.reasoning_content = secret_provider_text
        elif failure == "truncated":
            choice.finish_reason = "length"
        elif failure == "refusal":
            choice.message.refusal = secret_provider_text
        elif failure == "no-choices":
            response.choices = []
        elif failure == "non-stop":
            choice.finish_reason = "content_filter"
        elif failure == "tool-call":
            choice.message.tool_calls = [secret_provider_text]
        return response

    cache = tmp_path / "cache"
    mock = MockChatClient(transform=transform, compact=True)
    audited = audit_findings([candidate], _deepseek_settings(), use_llm=True, cache_dir=cache, client=mock)
    baseline = audit_findings([candidate], Settings())
    assert audited.mode == "Deterministic-Fallback"
    assert audited.findings == baseline.findings
    retried = {"invalid-json", "mixed-prose", "invalid-enum", "coerced-bool", "extra-field",
               "wrong-id", "missing-content"}
    assert len(mock.calls) == (3 if failure in retried else 1)
    assert audited.warnings
    schema_warning = "模型未返回符合结构要求的审计 JSON"
    expected_reason = {
        "api": "模型请求超时",
        "missing-content": "模型返回了空内容",
        "truncated": "模型输出达到长度限制",
        "invalid-json": schema_warning + "（JSON 格式错误）",
        "mixed-prose": schema_warning + "（JSON 格式错误）",
        "invalid-enum": schema_warning + "（字段校验失败）",
        "coerced-bool": schema_warning + "（字段校验失败）",
        "extra-field": schema_warning + "（字段校验失败）",
        "wrong-id": schema_warning + "（发现 ID 不匹配）",
    }.get(failure, schema_warning)
    assert expected_reason in audited.warnings[0]
    assert secret_provider_text not in audited.model_dump_json()
    assert not cache.exists()


def test_explicit_chat_mode_works_at_a_non_deepseek_endpoint(monkeypatch):
    _deepseek_environment(
        monkeypatch, OPENAI_BASE_URL="https://gateway.example/v1",
        OPENAI_API_KEY="synthetic-chat-key", RSA_AUDITOR_API_MODE="chat_completions",
        RSA_AUDITOR_FAST_MODEL="fast-test", RSA_AUDITOR_DEEP_MODEL="deep-test",
    )
    mock = MockChatClient()
    result = audit_findings([_finding()], Settings.from_env(), use_llm=True, client=mock)
    assert result.mode == "LLM-Audited"
    assert [model for model, _ in mock.calls] == ["deep-test"]
    assert "reasoning_effort" not in mock.options[0]
    assert "thinking" not in mock.options[0].get("extra_body", {})


def test_same_endpoint_and_models_keep_chat_and_responses_cache_separate(tmp_path):
    findings = [_finding()]
    responses = MockClient()
    responses_settings = _deepseek_settings(api_mode="responses")
    old_result = audit_findings(findings, responses_settings, use_llm=True, cache_dir=tmp_path, client=responses)
    assert old_result.mode == "LLM-Audited"
    assert len(responses.calls) == 1

    chat = MockChatClient()
    chat_settings = _deepseek_settings()
    new_result = audit_findings(findings, chat_settings, use_llm=True, cache_dir=tmp_path, client=chat)
    assert new_result.mode == "LLM-Audited"
    assert len(chat.calls) == 1

    for settings, factory, expected in (
        (responses_settings, MockClient, old_result),
        (chat_settings, MockChatClient, new_result),
    ):
        unused = factory()
        assert audit_findings(findings, settings, use_llm=True, cache_dir=tmp_path, client=unused) == expected
        assert unused.calls == []


def _deepseek_environment(monkeypatch, **variables):
    for name in (
        "OPENAI_API_KEY", "OPENAI_BASE_URL", "DEEPSEEK_API_KEY", "RSA_AUDITOR_PROVIDER",
        "RSA_AUDITOR_API_MODE", "RSA_AUDITOR_FAST_MODEL", "RSA_AUDITOR_DEEP_MODEL",
        "RSA_AUDITOR_API_TIMEOUT",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in variables.items():
        monkeypatch.setenv(name, value)


def test_explicit_deepseek_environment_still_makes_no_request_without_llm(monkeypatch, tmp_path):
    _deepseek_environment(
        monkeypatch, RSA_AUDITOR_PROVIDER="deepseek", DEEPSEEK_API_KEY="synthetic-env-key",
    )
    settings = Settings.from_env()
    assert settings.openai_base_url == "https://api.deepseek.com"
    assert settings.openai_api_key is not None
    assert settings.openai_api_key.get_secret_value() == "synthetic-env-key"

    mock = MockChatClient()
    cache = tmp_path / "cache"
    result = audit_findings([_finding()], settings, cache_dir=cache, client=mock)
    assert result.mode == "Deterministic"
    assert mock.calls == []
    assert not cache.exists()


@pytest.mark.parametrize(
    "endpoint",
    [None, "https://api.deepseek.com.attacker.invalid/v1", "http://api.deepseek.com",
     "https://user@api.deepseek.com", "https://api.deepseek.com:444"],
)
def test_deepseek_env_key_is_not_reused_for_other_endpoints(monkeypatch, endpoint):
    environment = {"DEEPSEEK_API_KEY": "synthetic-env-key"}
    if endpoint is not None:
        environment["OPENAI_BASE_URL"] = endpoint
    _deepseek_environment(monkeypatch, **environment)

    assert Settings.from_env().openai_api_key is None


def test_deepseek_auto_config_uses_official_endpoint_and_openai_key_precedence(monkeypatch):
    _deepseek_environment(
        monkeypatch, OPENAI_BASE_URL="https://api.deepseek.com/v1",
        OPENAI_API_KEY="synthetic-openai-key", DEEPSEEK_API_KEY="alternate-deepseek-key",
    )
    settings = Settings.from_env()
    assert settings.openai_api_key is not None
    assert settings.openai_api_key.get_secret_value() == "synthetic-openai-key"
    assert (settings.fast_model, settings.deep_model) == ("deepseek-flash", "deepseek-v4-pro")

    mock = MockChatClient()
    result = audit_findings([_finding()], settings, use_llm=True, client=mock)
    assert result.mode == "LLM-Audited"
    assert mock.calls[0][0] == "deepseek-v4-pro"


def test_provider_debug_logs_do_not_expose_response_errors_or_credentials(caplog):
    logger = logging.getLogger("openai._base_client")
    marker = "opaque-provider-response-and-secret"

    def transform(response, output):
        try:
            raise TimeoutError(marker)
        except TimeoutError:
            logger.debug("provider response %s", marker, exc_info=True)
            raise

    with caplog.at_level(logging.DEBUG, logger=logger.name):
        result = audit_findings([_finding()], _deepseek_settings(), use_llm=True,
                                client=MockChatClient(transform=transform))
        logger.debug("diagnostics restored after audit")

    assert result.mode == "Deterministic-Fallback"
    assert marker not in caplog.text + result.model_dump_json()
    assert "diagnostics restored after audit" in caplog.text


def test_invalid_api_mode_is_sanitized_and_only_affects_explicit_llm(monkeypatch, scan_target, tmp_path):
    from rsa_auditor.cli import app

    invalid_value = "unsupported-mode-secret-value"
    _deepseek_environment(
        monkeypatch, RSA_AUDITOR_API_MODE=invalid_value, RSA_AUDITOR_PROVIDER="deepseek",
        DEEPSEEK_API_KEY="synthetic-env-key",
    )
    runner = CliRunner()
    args = ["scan", str(scan_target), "--output-dir", str(tmp_path / "results")]

    offline = runner.invoke(app, args)
    assert offline.exit_code == 0, offline.output
    assert "Deterministic" in offline.output

    online = runner.invoke(app, [*args, "--llm"])
    assert online.exit_code == 1
    assert "RSA_AUDITOR_API_MODE must be" in online.output
    assert invalid_value not in online.output


@pytest.mark.parametrize(
    "variables, expected",
    [
        ({}, 30.0),
        ({"OPENAI_BASE_URL": "https://api.deepseek.com/v1"}, 120.0),
        ({"RSA_AUDITOR_PROVIDER": "deepseek"}, 120.0),
        ({"OPENAI_BASE_URL": "https://api.deepseek.com.other.example"}, 30.0),
        ({"RSA_AUDITOR_PROVIDER": "deepseek", "RSA_AUDITOR_API_TIMEOUT": "42.5"}, 42.5),
        ({"OPENAI_BASE_URL": "https://gateway.example/v1", "RSA_AUDITOR_API_TIMEOUT": "75"}, 75.0),
    ],
)
def test_api_timeout_defaults_and_override(monkeypatch, variables, expected):
    _deepseek_environment(monkeypatch, **variables)
    assert Settings.from_env().api_timeout == expected


@pytest.mark.parametrize("invalid", ["not-a-timeout-secret", "0", "-1", "nan", "inf", "-inf"])
def test_invalid_api_timeout_is_rejected_without_echoing_credentials(monkeypatch, invalid):
    _deepseek_environment(monkeypatch, RSA_AUDITOR_API_TIMEOUT=invalid)
    with pytest.raises(ValueError, match="RSA_AUDITOR_API_TIMEOUT") as error:
        Settings.from_env()
    assert "not-a-timeout-secret" not in str(error.value)


def test_configured_deepseek_timeout_is_passed_to_sdk(monkeypatch):
    _deepseek_environment(
        monkeypatch, RSA_AUDITOR_PROVIDER="deepseek", DEEPSEEK_API_KEY="synthetic-env-key",
        RSA_AUDITOR_API_TIMEOUT="42.5",
    )
    constructed = []
    closed = []
    client = MockChatClient()
    client.close = lambda: closed.append(True)

    def openai_factory(**kwargs):
        constructed.append(kwargs)
        return client

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=openai_factory))
    result = audit_findings([_finding()], Settings.from_env(), use_llm=True)

    assert result.mode == "LLM-Audited"
    assert len(constructed) == 1
    assert constructed[0]["timeout"] == 42.5
    assert constructed[0]["base_url"] == "https://api.deepseek.com"
    assert closed == [True]


@pytest.mark.parametrize(
    "algorithm, usage_hint, snippet, context, proposed_role, expected_role, expected_tier",
    [
        ("RSA-2048", "key_generation", "client.doHandshake()", "public TLS edge",
         "key_exchange", "key_exchange", "P0"),
        ("RSA-2048", "key_generation", "shared_key = peer.exchange(local)", "",
         "key_exchange", "key_exchange", "P1"),
        ("RSA-2048", "key_generation", "engine.computeSharedKey(peer)", "long-term confidential data",
         "key_exchange", "key_exchange", "P0"),
        ("RSA-2048", "key_generation", "peer.startKex()", "",
         "key_exchange", "key_exchange", "P1"),
        ("X25519", "library_usage", "handshake()", "",
         "key_exchange", "key_exchange", "P1"),
        ("RSA-2048", "key_generation", "checkSessionMaterial()", "此处用于密钥交换。",
         "key_exchange", "key_exchange", "P1"),
        ("RSA-2048", "key_generation", "key.verifySignature(message)", "",
         "digital_signature", "digital_signature", "P2"),
        ("PKCS1-v1_5", "padding", "padding.PKCS1v15()", "",
         "digital_signature", "digital_signature", "P2"),
        ("RSA-PSS", "padding", "getConfiguredPadding()", "",
         "digital_signature", "digital_signature", "P2"),
        ("RSA-2048", "key_generation", "wrapped = public_key.encrypt(payload)", "",
         "asymmetric_encryption", "asymmetric_encryption", "P1"),
        ("OAEP", "padding", "makeCipherText()", "",
         "asymmetric_encryption", "asymmetric_encryption", "P1"),
        ("RSA-2048", "key_generation", "load_local_key()", "",
         "key_exchange", "unknown", "P1"),
        ("RSA-2048", "key_generation", "load_local_key()", "",
         "asymmetric_encryption", "unknown", "P1"),
        ("PKCS1-v1_5", "padding", "key.decrypt(data, padding.PKCS1v15())", "",
         "digital_signature", "unknown", "P2"),
        ("SHA-1", "hash", "key.sign(payload, hashes.SHA1())", "",
         "digital_signature", "unknown", "P2"),
        ("RSA-2048", "signature", "key.exchange(peer)", "public TLS edge",
         "key_exchange", "digital_signature", "P2"),
    ],
)
def test_model_role_refinement_uses_local_evidence_and_risk(
    algorithm, usage_hint, snippet, context, proposed_role, expected_role, expected_tier,
):
    def suggest(_model, _candidates, decisions):
        decisions[0].update({
            "crypto_role": proposed_role,
            "protocol_boundary": "public_tls_edge",
            "hndl_risk_tier": "P0" if expected_tier != "P0" else "P3",
            "recommended_action": "AddCryptoAgility",
        })
        return decisions

    candidate = _finding(
        algorithm=algorithm, usage_hint=usage_hint, code_snippet=snippet, enclosing_context=context,
    )
    local = audit_findings([candidate], Settings()).findings[0]
    audited = audit_findings([candidate], _settings(), use_llm=True, client=MockClient(suggest))
    result = audited.findings[0]

    assert audited.mode == "LLM-Audited"
    assert result.crypto_role == expected_role
    assert result.hndl_risk_tier == expected_tier
    assert result.protocol_boundary == (
        "public_tls_edge" if context == "public TLS edge" and expected_role == "key_exchange" else "unknown"
    )
    allows_refinement = expected_role != local.crypto_role
    if allows_refinement:
        assert "由模型辅助归类，待人工核实" in result.rationale
        links = {ref.url for ref in result.references}
        expected_fips = "204" if expected_role == "digital_signature" else "203"
        assert f"https://csrc.nist.gov/pubs/fips/{expected_fips}/final" in links
        assert "https://invalid.example/" not in links
        assert "arbitrary provider prose" not in result.model_dump_json()
    else:
        assert result == local


def test_model_assisted_dual_track_uses_only_local_review_language():
    candidate = _finding(usage_hint="signature")
    audited = audit_findings([candidate], _settings(), use_llm=True, client=MockClient())
    result = audited.findings[0]

    assert audited.mode == "LLM-Audited"
    assert result.recommended_action == "DualTrackMigration"
    assert "由模型辅助归类，待人工核实" in result.rationale
    assert "分阶段保留既有验签路径" in result.migration_notes
    assert "arbitrary provider prose" not in result.model_dump_json()



@pytest.mark.parametrize(
    "endpoint, completed_on",
    [
        ("https://api.deepseek.com", 2),
        ("https://api.deepseek.com", 3),
        ("https://gateway.example/v1", 3),
    ],
)
def test_blank_chat_retries_use_stronger_json_prompt_and_preserve_outbound_boundaries(endpoint, completed_on):
    original_provider_text = "opaque-reasoning-text-do-not-save"
    mock = MockChatClient()

    def blank_then_valid(response, _output):
        if len(mock.calls) < completed_on:
            response.choices[0].message.content = " \r\n\t "
            response.choices[0].message.reasoning_content = original_provider_text
        return response

    mock.transform = blank_then_valid
    candidate = _finding(
        usage_hint="signature", code_snippet='api_key = "synthetic-hidden-value"\npriv.sign(payload)',
    )
    result = audit_findings(
        [candidate], _deepseek_settings(openai_base_url=endpoint), use_llm=True, client=mock,
    )

    assert result.mode == "LLM-Audited"
    assert not result.warnings
    assert result.findings[0].recommended_action == "DualTrackMigration"
    assert result.redacted_count == 1
    assert len(mock.calls) == completed_on
    assert len({json.dumps(body, sort_keys=True) for _, body in mock.calls}) == 1
    assert all("[REDACTED_SECRET]" in body["code_snippet"] for _, body in mock.calls)
    assert mock.system_prompts[0] != mock.system_prompts[1]
    assert "json" in mock.system_prompts[1].lower()
    assert original_provider_text not in result.model_dump_json() + repr(mock.calls)
    assert "synthetic-hidden-value" not in result.model_dump_json() + repr(mock.calls)
    if endpoint == "https://api.deepseek.com":
        assert mock.options[0]["reasoning_effort"] == "low"
        assert "thinking" not in mock.options[0].get("extra_body", {})
        if completed_on == 3:
            assert "thinking" not in mock.options[1].get("extra_body", {})
            assert mock.options[2]["extra_body"]["thinking"] == {"type": "disabled"}
    else:
        assert all("reasoning_effort" not in options for options in mock.options)
        assert all("thinking" not in options.get("extra_body", {}) for options in mock.options)


def test_chat_retries_blank_and_invalid_json_then_recovers():
    mock = MockChatClient(compact=True)

    def blank_invalid_then_valid(response, _output):
        attempts = len(mock.calls)
        if attempts == 1:
            response.choices[0].message.content = "    "
        elif attempts == 2:
            response.choices[0].message.content = "not JSON"
        return response

    mock.transform = blank_invalid_then_valid
    result = audit_findings(
        [_finding(usage_hint="signature")], _deepseek_settings(), use_llm=True, client=mock,
    )

    assert result.mode == "LLM-Audited"
    assert result.findings[0].recommended_action == "DualTrackMigration"
    assert len(mock.calls) == 3
    assert mock.options[2]["extra_body"]["thinking"] == {"type": "disabled"}


def test_nonretryable_envelope_error_stops_a_chat_repair_attempt(tmp_path):
    mock = MockChatClient(compact=True)

    def invalid_then_truncated(response, _output):
        if len(mock.calls) == 1:
            response.choices[0].message.content = "not JSON"
        else:
            response.choices[0].finish_reason = "length"
        return response

    mock.transform = invalid_then_truncated
    result = audit_findings(
        [_finding()], _deepseek_settings(), use_llm=True, cache_dir=tmp_path / "cache", client=mock,
    )

    assert result.mode == "Deterministic-Fallback"
    assert "模型输出达到长度限制" in result.warnings[0]
    assert len(mock.calls) == 2
    assert not (tmp_path / "cache").exists()


@pytest.mark.parametrize("fault", ["blank", "invalid-json", "invalid-fields", "wrong-id"])
def test_persistent_chat_fault_preserves_neighbor_decisions_and_only_retries_failed_entry(tmp_path, fault):
    candidates = [_finding(index, usage_hint="signature") for index in (1, 2, 3)]
    first, failed, last = [candidate.finding_id for candidate in candidates]
    cache_dir = tmp_path / "cache"

    def fail_one(response, output):
        if output["finding_id"] == failed:
            contents = {
                "blank": "    ",
                "invalid-json": "{opaque-failing-provider-prose",
                "invalid-fields": json.dumps(output | {"crypto_role": "opaque-failing-provider-prose"}),
                "wrong-id": json.dumps(output | {"finding_id": "opaque-failing-provider-prose"}),
            }
            response.choices[0].message.content = contents[fault]
        return response

    mock = MockChatClient(transform=fail_one, compact=True)
    result = audit_findings(
        candidates, _deepseek_settings(), use_llm=True, cache_dir=cache_dir, client=mock,
    )

    assert result.mode == "LLM-Partial"
    expected_reason = {
        "blank": "空内容", "invalid-json": "JSON 格式错误",
        "invalid-fields": "字段校验失败", "wrong-id": "发现 ID 不匹配",
    }[fault]
    assert any(expected_reason in warning for warning in result.warnings)
    assert [payload["finding_id"] for _, payload in mock.calls] == [first, failed, failed, failed, last]
    assert [finding.finding_id for finding in result.findings] == [first, failed, last]
    assert [finding.recommended_action for finding in result.findings] == [
        "DualTrackMigration", "AddCryptoAgility", "DualTrackMigration",
    ]
    assert result.findings[1] == audit_findings([candidates[1]], Settings()).findings[0]
    cache = (cache_dir / "audit_cache.json").read_text(encoding="utf-8")
    assert len(json.loads(cache)) == 2
    assert "opaque-failing-provider-prose" not in cache + result.model_dump_json()

    recovered = MockChatClient()
    replay = audit_findings(
        candidates, _deepseek_settings(), use_llm=True, cache_dir=cache_dir, client=recovered,
    )
    assert replay.mode == "LLM-Audited"
    assert not replay.warnings
    assert [payload["finding_id"] for _, payload in recovered.calls] == [failed]
    assert replay.findings[0] == result.findings[0]
    assert replay.findings[2] == result.findings[2]
    assert replay.findings[1].recommended_action == "DualTrackMigration"
    assert len(json.loads((cache_dir / "audit_cache.json").read_text(encoding="utf-8"))) == 3


@pytest.mark.parametrize("fault", ["blank", "duplicate-id"])
def test_persistent_fast_batch_fault_falls_back_locally_and_later_work_continues(tmp_path, fault):
    candidates = [
        _finding(1, confidence="low", code_snippet="priv.sign(payload)"),
        *[_finding(index, is_test_path=True) for index in range(2, 12)],
        _finding(12, usage_hint="signature"),
    ]
    first_batch = [candidate.finding_id for candidate in candidates[:10]]
    next_fast = candidates[10].finding_id
    deep = candidates[11].finding_id
    cache_dir = tmp_path / "cache"

    def fail_first_batch(response, output):
        rows = output.get("findings")
        if rows and rows[0]["finding_id"] == first_batch[0]:
            if fault == "blank":
                response.choices[0].message.content = "    "
            else:
                rows[1]["finding_id"] = rows[0]["finding_id"]
                response.choices[0].message.content = json.dumps(output)
        return response

    mock = MockChatClient(transform=fail_first_batch, compact=True)
    result = audit_findings(
        candidates, _deepseek_settings(), use_llm=True, cache_dir=cache_dir, client=mock,
    )

    assert result.mode == "LLM-Partial"
    expected_reason = "空内容" if fault == "blank" else "发现 ID 不匹配"
    assert any(expected_reason in warning for warning in result.warnings)
    assert [(model, [item["finding_id"] for item in payload]) for model, payload in mock.calls[:-1]] == [
        ("deepseek-flash", first_batch),
        ("deepseek-flash", first_batch),
        ("deepseek-flash", first_batch),
        ("deepseek-flash", [next_fast]),
    ]
    assert mock.calls[-1][0] == "deepseek-v4-pro"
    assert mock.calls[-1][1]["finding_id"] == deep
    assert result.findings[:10] == audit_findings(candidates[:10], Settings()).findings
    assert result.findings[10].recommended_action == "IgnoreTestOrMock"
    assert result.findings[11].recommended_action == "DualTrackMigration"
    assert len(json.loads((cache_dir / "audit_cache.json").read_text(encoding="utf-8"))) == 2



def test_reordered_compact_fast_batch_preserves_decision_to_id_mapping():
    false_positive = _finding(1, confidence="low")
    production = _finding(2, confidence="low", code_snippet="private_key.sign(payload)")

    def reverse_batch(response, output):
        if rows := output.get("findings"):
            rows[0]["is_false_positive"] = True
            rows.reverse()
            response.choices[0].message.content = json.dumps(output)
        return response

    mock = MockChatClient(transform=reverse_batch, compact=True)
    result = audit_findings(
        [false_positive, production], _deepseek_settings(), use_llm=True, client=mock,
    )

    assert result.mode == "LLM-Audited"
    assert len(mock.calls) == 2
    assert mock.calls[0][0] == "deepseek-flash"
    assert mock.calls[1][0] == "deepseek-v4-pro"
    assert mock.calls[1][1]["finding_id"] == production.finding_id
    assert [finding.finding_id for finding in result.findings] == [false_positive.finding_id, production.finding_id]
    assert result.findings[0].is_false_positive
    assert not result.findings[1].is_false_positive
    assert result.findings[1].crypto_role == "digital_signature"


@pytest.mark.parametrize("mismatch", ["missing", "unexpected"])
def test_chat_retries_bad_fast_id_set_before_accepting_a_complete_batch(mismatch):
    mock = MockChatClient(compact=True)

    def incomplete_then_complete(response, output):
        if len(mock.calls) == 1:
            rows = output["findings"]
            if mismatch == "missing":
                rows.pop()
            else:
                rows[-1]["finding_id"] = "unrequested-provider-id"
            response.choices[0].message.content = json.dumps(output)
        return response

    mock.transform = incomplete_then_complete
    candidates = [_finding(index, is_test_path=True) for index in (1, 2)]
    result = audit_findings(candidates, _deepseek_settings(), use_llm=True, client=mock)

    assert result.mode == "LLM-Audited"
    assert not result.warnings
    assert len(mock.calls) == 2
    assert [finding.finding_id for finding in result.findings] == [candidate.finding_id for candidate in candidates]
    assert all(finding.recommended_action == "IgnoreTestOrMock" for finding in result.findings)


def test_chat_does_not_project_invalid_full_legacy_output():
    def malformed_legacy(response, output):
        partial = output | {"is_production_code": "true"}
        response.choices[0].message.content = json.dumps(partial)
        return response

    mock = MockChatClient(transform=malformed_legacy)
    result = audit_findings([_finding()], _deepseek_settings(), use_llm=True, client=mock)

    assert result.mode == "Deterministic-Fallback"
    assert "字段校验失败" in result.warnings[0]
    assert len(mock.calls) == 3
