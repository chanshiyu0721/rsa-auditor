"""Environment-based settings for explicitly enabled model auditing."""

import os
from math import isfinite
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr

ApiMode = Literal["auto", "responses", "chat_completions"]
ResolvedApiMode = Literal["responses", "chat_completions"]
_API_MODES = {"auto", "responses", "chat_completions"}
_DEEPSEEK_BASE_URL = "https://api.deepseek.com"
_DEEPSEEK_API_TIMEOUT = 120.0


def _hostname(url: str | None) -> str | None:
    try:
        return urlsplit(url).hostname if url else None
    except ValueError:
        return None


def _is_deepseek_endpoint(url: str | None) -> bool:
    if not url:
        return False
    try:
        endpoint = urlsplit(url)
        return (
            endpoint.scheme == "https"
            and endpoint.hostname == "api.deepseek.com"
            and endpoint.port in (None, 443)
            and endpoint.username is None
            and endpoint.password is None
        )
    except ValueError:
        return False


class Settings(BaseModel):
    """Keep credentials out of representations and environment-independent defaults."""

    model_config = ConfigDict(extra="forbid")

    openai_api_key: SecretStr | None = None
    openai_base_url: str | None = None
    api_mode: ApiMode = "auto"
    api_timeout: float = Field(default=30.0, gt=0, allow_inf_nan=False)
    fast_model: str = "gpt-5-mini"
    deep_model: str = "gpt-5"

    @property
    def is_deepseek_endpoint(self) -> bool:
        return _is_deepseek_endpoint(self.openai_base_url)

    @property
    def resolved_api_mode(self) -> ResolvedApiMode:
        if self.api_mode != "auto":
            return self.api_mode
        if not self.openai_base_url or _hostname(self.openai_base_url) == "api.openai.com":
            return "responses"
        return "chat_completions"

    @classmethod
    def from_env(cls) -> "Settings":
        api_mode = os.environ.get("RSA_AUDITOR_API_MODE", "").strip() or "auto"
        if api_mode not in _API_MODES:
            raise ValueError("RSA_AUDITOR_API_MODE must be auto, responses, or chat_completions")

        base_url = os.environ.get("OPENAI_BASE_URL", "").strip() or None
        provider = os.environ.get("RSA_AUDITOR_PROVIDER", "").strip().casefold()
        if base_url is None and provider == "deepseek":
            base_url = _DEEPSEEK_BASE_URL
        deepseek = _is_deepseek_endpoint(base_url)
        api_key = os.environ.get("OPENAI_API_KEY", "").strip()
        if not api_key and deepseek:
            api_key = os.environ.get("DEEPSEEK_API_KEY", "").strip()

        defaults = cls()
        default_timeout = _DEEPSEEK_API_TIMEOUT if deepseek else defaults.api_timeout
        timeout_text = os.environ.get("RSA_AUDITOR_API_TIMEOUT", "").strip()
        try:
            timeout = float(timeout_text) if timeout_text else default_timeout
        except ValueError:
            raise ValueError("RSA_AUDITOR_API_TIMEOUT must be a positive finite number of seconds") from None
        if not isfinite(timeout) or timeout <= 0:
            raise ValueError("RSA_AUDITOR_API_TIMEOUT must be a positive finite number of seconds")

        fast_default = "deepseek-flash" if deepseek else defaults.fast_model
        deep_default = "deepseek-v4-pro" if deepseek else defaults.deep_model
        return cls(
            openai_api_key=SecretStr(api_key) if api_key else None,
            openai_base_url=base_url,
            api_mode=api_mode,
            api_timeout=timeout,
            fast_model=os.environ.get("RSA_AUDITOR_FAST_MODEL", "").strip() or fast_default,
            deep_model=os.environ.get("RSA_AUDITOR_DEEP_MODEL", "").strip() or deep_default,
        )
