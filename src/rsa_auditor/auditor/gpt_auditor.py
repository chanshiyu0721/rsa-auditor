"""Offline audit first, with explicit opt-in to constrained GPT classification."""

import hashlib
import json
import logging
import re
from collections import Counter
from collections.abc import Callable, Sequence
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from threading import get_ident
from typing import TypeVar

from pydantic import BaseModel, ValidationError

from ..config import ResolvedApiMode, Settings
from ..models import RawFinding
from ..security.redactor import redact_text
from .cache import AuditCache
from .prompts import DEEP_SYSTEM, FAST_SYSTEM, PROMPT_VERSION, chat_json_prompt
from .rules import apply_model, rule_audit
from .schemas import AuditedFinding, AuditMode, AuditResult, ChatBatch, ChatDecision, FastBatch

_Result = TypeVar("_Result", bound=BaseModel)
_FAST_BATCH_SIZE = 10
_MAX_OUTPUT_TOKENS = 8192
_CHAT_ATTEMPT_SUFFIXES = (
    "",
    "\nReturn a non-empty JSON object. Use unknown values when evidence is inconclusive.",
    "\nBegin with { and complete the JSON object. Use only the requested fields and copy the IDs exactly.",
)
_JSON_FENCE = re.compile(r"```(?:json)?[ \t]*\r?\n(.*?)\r?\n```", re.IGNORECASE | re.DOTALL)


_TRANSPORT_LOGGERS = (
    "openai", "openai._base_client", "openai._response", "openai._legacy_response",
    "openai.lib.parsing", "openai.resources.responses.responses",
    "httpx", "httpcore.connection", "httpcore.http11", "httpcore.http2",
    "httpcore.proxy", "httpcore.socks",
)


class _InvalidModelOutput(ValueError):
    """The provider returned no usable structured decision."""


class _TruncatedModelOutput(_InvalidModelOutput):
    """The provider stopped before producing a complete decision."""


class _EmptyModelOutput(_InvalidModelOutput):
    """The provider returned no final content."""


class _RepairableChatOutput(_InvalidModelOutput):
    """A JSON format, field, or finding ID issue that another response can repair."""

    def __init__(self, category: str):
        self.category = category


def _output_failure_reason(error: _InvalidModelOutput) -> str:
    if isinstance(error, _TruncatedModelOutput):
        return "模型输出达到长度限制"
    if isinstance(error, _EmptyModelOutput):
        return "模型返回了空内容（重试后仍无结果）"
    generic = "模型未返回符合结构要求的审计 JSON"
    if isinstance(error, _RepairableChatOutput):
        return f"{generic}（{error.category}）"
    return generic


def _safe_failure_reason(error: Exception) -> str:
    suffix = "，已采用本地规则。"
    if isinstance(error, _InvalidModelOutput):
        return _output_failure_reason(error) + suffix
    if isinstance(error, ValidationError):
        return "模型未返回符合结构要求的审计 JSON" + suffix
    if isinstance(error, TimeoutError):
        return "模型请求超时" + suffix

    try:
        from openai import APIConnectionError, APIStatusError, APITimeoutError
    except ImportError:
        return "模型审计调用失败" + suffix

    if isinstance(error, APITimeoutError):
        return "模型请求超时" + suffix
    if isinstance(error, APIConnectionError):
        return "无法连接模型端点" + suffix
    if isinstance(error, APIStatusError):
        status = error.status_code
        if type(status) is int and 400 <= status <= 599:
            return f"模型端点返回 HTTP {status}" + suffix
    return "模型审计调用失败" + suffix


def _suppress_transport_logs(cleanup: ExitStack) -> None:
    # SDK debug logs can include raw exceptions, URLs, and response headers.
    audit_thread = get_ident()

    def outside_audit(_: logging.LogRecord) -> bool:
        return get_ident() != audit_thread

    for name in _TRANSPORT_LOGGERS:
        logger = logging.getLogger(name)
        logger.addFilter(outside_audit)
        cleanup.callback(logger.removeFilter, outside_audit)


@dataclass(frozen=True, slots=True)
class _Evidence:
    raw: RawFinding
    payload: dict
    context: str
    baseline: AuditedFinding
    redacted_count: int

    def key(
        self, stage: str, model: str, endpoint: str | None, api_mode: ResolvedApiMode
    ) -> str:
        material = [
            PROMPT_VERSION, stage, model, endpoint, api_mode,
            self.payload, self.baseline.model_dump(mode="json"),
        ]
        encoded = json.dumps(material, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


def _evidence(finding: RawFinding) -> _Evidence:
    fields = {
        "scanner": finding.scanner,
        "language": finding.language,
        "symbol_name": finding.symbol_name,
        "asset_type": finding.asset_type,
        "algorithm": finding.algorithm,
        "usage_hint": finding.usage_hint,
        "curve": finding.curve,
        "library": finding.library,
        "library_version": finding.library_version,
        "code_snippet": finding.code_snippet,
        "enclosing_context": finding.enclosing_context,
    }
    payload = {
        "finding_id": finding.finding_id,
        "is_test_path": finding.is_test_path,
        "confidence": finding.confidence,
        "key_size": finding.key_size,
        "start_line": finding.start_line,
    }
    count = 0
    for name, value in fields.items():
        if value is None:
            payload[name] = None
            continue
        result = redact_text(value)
        count += result.redacted_count
        # Redact before truncation, otherwise a secret could straddle the cutoff.
        limit = 4000 if name in {"code_snippet", "enclosing_context"} else 180
        payload[name] = result.text[:limit]
    path = redact_text(finding.file_path)
    context = "\n".join((path.text, payload["symbol_name"], payload["code_snippet"], payload["enclosing_context"]))
    baseline = rule_audit(finding, context=context)
    payload["references"] = [reference.model_dump(mode="json") for reference in baseline.references]
    return _Evidence(finding, payload, context, baseline, count + path.redacted_count)


def _chat_content(response: object) -> str:
    choices = getattr(response, "choices", None)
    if not choices or len(choices) != 1:
        raise _InvalidModelOutput
    choice = choices[0]
    if getattr(choice, "finish_reason", None) == "length":
        raise _TruncatedModelOutput
    if getattr(choice, "finish_reason", None) != "stop":
        raise _InvalidModelOutput
    message = getattr(choice, "message", None)
    if any(getattr(message, field, None) for field in ("refusal", "tool_calls", "function_call")):
        raise _InvalidModelOutput
    content = getattr(message, "content", None)
    if content is None or (isinstance(content, str) and not content.strip()):
        raise _EmptyModelOutput
    if not isinstance(content, str):
        raise _InvalidModelOutput
    content = content.strip()
    fence = _JSON_FENCE.fullmatch(content)
    return fence[1] if fence else content


def _chat_result(
    content: str, schema: type[_Result], baselines: Sequence[AuditedFinding],
) -> _Result:
    compact_schema = ChatBatch if schema is FastBatch else ChatDecision
    try:
        compact = compact_schema.model_validate_json(content, strict=True)
    except ValidationError as error:
        errors = error.errors(include_url=False, include_context=False, include_input=False)
        if any(item["type"] == "json_invalid" for item in errors):
            raise _RepairableChatOutput("JSON 格式错误") from None
        # Support earlier full responses while discarding fields controlled by local policy.
        try:
            legacy = schema.model_validate_json(content, strict=True)
        except ValidationError:
            raise _RepairableChatOutput("字段校验失败") from None
        legacy_items = legacy.findings if isinstance(legacy, FastBatch) else [legacy]
        decisions = [ChatDecision.model_validate(item, from_attributes=True) for item in legacy_items]
    else:
        decisions = compact.findings if isinstance(compact, ChatBatch) else [compact]

    by_id = {item.finding_id: item for item in decisions}
    if len(decisions) != len(baselines) or set(by_id) != {item.finding_id for item in baselines}:
        raise _RepairableChatOutput("发现 ID 不匹配")
    results = [by_id[baseline.finding_id].apply_to(baseline) for baseline in baselines]
    if schema is FastBatch:
        return schema.model_validate({"findings": results})
    return schema.model_validate(results[0])


def _structured(
    client: object,
    model: str,
    system: str,
    data: object,
    schema: type[_Result],
    *,
    baselines: Sequence[AuditedFinding],
    api_mode: ResolvedApiMode,
    deepseek: bool,
    on_request: Callable[[], None] | None,
) -> _Result:
    user_message = {"role": "user", "content": json.dumps(data, ensure_ascii=False)}
    if api_mode == "chat_completions":
        is_batch = schema is FastBatch
        compact_schema = ChatBatch if is_batch else ChatDecision
        prompt = chat_json_prompt(compact_schema.model_json_schema(), batch=is_batch)
        last_attempt = len(_CHAT_ATTEMPT_SUFFIXES) - 1
        for attempt, reminder in enumerate(_CHAT_ATTEMPT_SUFFIXES):
            chat_options = {}
            if deepseek:
                if is_batch or attempt == last_attempt:
                    chat_options = {"extra_body": {"thinking": {"type": "disabled"}}}
                else:
                    chat_options = {"reasoning_effort": "low"}
            if on_request is not None:
                on_request()
            response = client.chat.completions.create(
                model=model,
                messages=[{"role": "system", "content": prompt + reminder}, user_message],
                response_format={"type": "json_object"},
                max_tokens=_MAX_OUTPUT_TOKENS,
                **chat_options,
            )
            try:
                return _chat_result(_chat_content(response), schema, baselines)
            except (_EmptyModelOutput, _RepairableChatOutput):
                if attempt == last_attempt:
                    raise

    if api_mode != "responses":
        raise ValueError("Unsupported LLM API mode")
    if on_request is not None:
        on_request()
    response = client.responses.parse(
        model=model,
        input=[{"role": "system", "content": system}, user_message],
        text_format=schema,
        store=False,
        max_output_tokens=_MAX_OUTPUT_TOKENS,
    )
    if response.status != "completed" or response.output_parsed is None:
        raise _InvalidModelOutput
    return schema.model_validate(response.output_parsed)


def _fast_screen(
    evidence: Sequence[_Evidence], client: object, settings: Settings, cache: AuditCache,
    api_mode: ResolvedApiMode, on_request: Callable[[], None] | None,
) -> tuple[dict[str, AuditedFinding], dict[str, str]]:
    candidates = [item for item in evidence if item.raw.is_test_path or item.raw.confidence == "low"]
    results = {}
    fallbacks: dict[str, str] = {}
    pending: list[tuple[str, _Evidence]] = []
    for item in candidates:
        key = item.key("fast", settings.fast_model, settings.openai_base_url, api_mode)
        cached = cache.get(key, item.baseline)
        if cached is None:
            pending.append((key, item))
        else:
            results[item.raw.finding_id] = cached

    for start in range(0, len(pending), _FAST_BATCH_SIZE):
        batch = pending[start:start + _FAST_BATCH_SIZE]
        expected = [item.raw.finding_id for _, item in batch]
        try:
            response = _structured(
                client, settings.fast_model, FAST_SYSTEM, [item.payload for _, item in batch], FastBatch,
                baselines=[item.baseline for _, item in batch],
                api_mode=api_mode, deepseek=settings.is_deepseek_endpoint, on_request=on_request,
            )
        except _InvalidModelOutput as error:
            if api_mode != "chat_completions":
                raise
            reason = _output_failure_reason(error)
            fallbacks.update(dict.fromkeys(expected, reason))
            continue
        if [finding.finding_id for finding in response.findings] != expected:
            raise _InvalidModelOutput
        for (key, item), finding in zip(batch, response.findings, strict=True):
            cache.add(key, finding)
            results[item.raw.finding_id] = finding
    return results, fallbacks


def _audit_with_model(
    evidence: Sequence[_Evidence], client: object, settings: Settings, cache: AuditCache,
    on_request: Callable[[], None] | None,
) -> tuple[list[AuditedFinding], Counter[str]]:
    api_mode = settings.resolved_api_mode
    fast, fallbacks = _fast_screen(evidence, client, settings, cache, api_mode, on_request)
    results = []
    for item in evidence:
        baseline = item.baseline
        if item.raw.finding_id in fallbacks:
            results.append(baseline)
            continue
        if reviewed := fast.get(item.raw.finding_id):
            reviewed = apply_model(item.raw, baseline, reviewed, context=item.context)
            if item.raw.is_test_path or reviewed.is_false_positive:
                results.append(reviewed)
                continue

        key = item.key("deep", settings.deep_model, settings.openai_base_url, api_mode)
        suggested = cache.get(key, baseline)
        if suggested is None:
            try:
                suggested = _structured(
                    client, settings.deep_model, DEEP_SYSTEM, item.payload, AuditedFinding,
                    baselines=[baseline],
                    api_mode=api_mode, deepseek=settings.is_deepseek_endpoint, on_request=on_request,
                )
            except _InvalidModelOutput as error:
                if api_mode != "chat_completions":
                    raise
                results.append(baseline)
                fallbacks[item.raw.finding_id] = _output_failure_reason(error)
                continue
            if suggested.finding_id != item.raw.finding_id:
                raise _InvalidModelOutput
            cache.add(key, suggested)
        results.append(apply_model(item.raw, baseline, suggested, context=item.context))
    return results, Counter(fallbacks.values())


def audit_findings(
    findings: Sequence[RawFinding],
    settings: Settings,
    *,
    use_llm: bool = False,
    cache_dir: Path | None = None,
    client: object | None = None,
    on_request: Callable[[], None] | None = None,
) -> AuditResult:
    """Audit findings and optionally observe each provider request attempt, including repairs."""
    evidence = [_evidence(finding) for finding in findings]
    baseline = [item.baseline for item in evidence]
    redacted_count = sum(item.redacted_count for item in evidence)
    if not use_llm or not evidence:
        return AuditResult(findings=baseline, mode="Deterministic", redacted_count=redacted_count, warnings=[])

    failure = "模型审计调用失败，已采用本地规则。"
    if not settings.openai_api_key or not settings.openai_api_key.get_secret_value().strip():
        failure = "未配置 OPENAI_API_KEY，已采用本地规则。"
    elif not settings.fast_model or not settings.deep_model:
        failure = "GPT 审计型号配置不完整，已采用本地规则。"
    else:
        cache = AuditCache(cache_dir)
        try:
            with ExitStack() as cleanup:
                _suppress_transport_logs(cleanup)
                if client is None:
                    from openai import OpenAI

                    client = OpenAI(
                        api_key=settings.openai_api_key.get_secret_value(),
                        base_url=settings.openai_base_url,
                        timeout=settings.api_timeout,
                        max_retries=0,
                    )
                    cleanup.callback(client.close)
                results, fallback_reasons = _audit_with_model(evidence, client, settings, cache, on_request)
        except ImportError:
            failure = "未安装可选 OpenAI SDK，已采用本地规则。"
        except Exception as error:
            # Report only the error category or a numeric status, never provider text.
            failure = _safe_failure_reason(error)
        else:
            warnings = [f"{reason}，{count} 条发现采用本地规则。"
                        for reason, count in fallback_reasons.items()]
            mode: AuditMode = "LLM-Audited"
            fallback_count = fallback_reasons.total()
            if fallback_count:
                mode = "Deterministic-Fallback" if fallback_count == len(evidence) else "LLM-Partial"
            try:
                cache.save()
            except OSError:
                warnings.append("审计缓存无法写入，本次审计结果仍可使用。")
            return AuditResult(
                findings=results, mode=mode, redacted_count=redacted_count, warnings=warnings
            )
    return AuditResult(
        findings=baseline, mode="Deterministic-Fallback", redacted_count=redacted_count, warnings=[failure]
    )
