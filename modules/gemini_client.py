"""Shared Gemini client, model id, and retry/fallback policy.

The primary model id matches the identifier documented by the installed
google-genai SDK. Controlled fallback to verified Flash-Lite models is
used only when the primary model fails with quota (429) or transient
capacity/server errors (500, 502, 503, 504).
"""

import logging
import os
import time
from dataclasses import dataclass, field

from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv()

MODEL_ID = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
FALLBACK_MODEL_IDS = ("gemini-3.5-flash-lite", "gemini-3.1-flash-lite")
EMBEDDING_MODEL_ID = "gemini-embedding-001"

# Hide the SDK's informational AFC trace. Real failures are still raised.
logging.getLogger("google_genai.chats").setLevel(logging.WARNING)
logging.getLogger("google_genai.models").setLevel(logging.WARNING)

MAX_ATTEMPTS = 3
FALLBACK_ATTEMPTS = 2
BACKOFF_SECONDS = (1, 2, 4)
REQUEST_TIMEOUT_MS = 25000

_client = None


@dataclass
class AnalysisOutcome:
    ok: bool
    text: str = ""
    error: str | None = None
    elapsed_seconds: float = 0.0
    risk_level: str | None = None
    sources: list[str] = field(default_factory=list)
    model_used: str | None = None


def get_api_key():
    key = os.getenv("GEMINI_API_KEY")
    if key:
        return key
    try:
        import streamlit as st

        return st.secrets.get("GEMINI_API_KEY")
    except Exception:
        return None


def api_key_configured():
    return bool(get_api_key())


def get_client():
    global _client
    if _client is None:
        api_key = get_api_key()
        if not api_key:
            raise ValueError(
                "Gemini API key not found. Set GEMINI_API_KEY in .env."
            )
        # Disable hidden SDK retries (which default to 5 attempts / up to 60s delay)
        # so call_with_retry / call_with_fallback remain the single controlled retry policy.
        _client = genai.Client(
            api_key=api_key,
            http_options=types.HttpOptions(
                timeout=REQUEST_TIMEOUT_MS,
                retry_options=types.HttpRetryOptions(attempts=1),
            ),
        )
    return _client


def _error_code(error):
    code = getattr(error, "code", None)
    if code is None:
        code = getattr(error, "status_code", None)
    return code


def is_quota_error(error):
    if _error_code(error) == 429:
        return True
    message = str(error).upper()
    return "RESOURCE_EXHAUSTED" in message or "429" in message


def is_retryable(error):
    code = _error_code(error)
    if code in (429, 500, 502, 503, 504):
        return True

    message = str(error).upper()
    if any(
        token in message
        for token in (
            "RESOURCE_EXHAUSTED",
            "UNAVAILABLE",
            "DEADLINE_EXCEEDED",
            "TIMEOUT",
            "TIMED OUT",
        )
    ):
        return True

    for token in ("429", "500", "502", "503", "504"):
        if token in message:
            return True
    return False


def friendly_error(error):
    if isinstance(error, ValueError) and "GEMINI_API_KEY" in str(error):
        return str(error)
    if is_quota_error(error):
        return (
            "Gemini API quota limit reached (429 RESOURCE_EXHAUSTED) across "
            "the configured models. Check your Gemini API plan/quota or wait "
            "a short time before trying again. No analysis was produced."
        )
    if is_retryable(error):
        return (
            "Gemini is temporarily unavailable because of high demand "
            "or a transient server error (500, 502, 503, or 504). "
            "The request was retried with backoff and did not complete. "
            "Wait a short time and try again. No analysis was produced."
        )
    return f"The request failed: {error}"


def call_with_retry(operation, max_attempts=MAX_ATTEMPTS):
    """Run an API call, retrying only temporary capacity and server errors."""
    last_error = None
    for attempt in range(max_attempts):
        try:
            return operation()
        except Exception as error:
            last_error = error
            if not is_retryable(error) or attempt == max_attempts - 1:
                raise
            time.sleep(BACKOFF_SECONDS[attempt])
    raise last_error


def candidate_models():
    """Return ordered deduplicated list of primary + fallback Gemini models."""
    seen = []
    for model_id in (MODEL_ID, *FALLBACK_MODEL_IDS):
        if model_id and model_id not in seen:
            seen.append(model_id)
    return seen


def call_with_fallback(operation_for_model):
    """Try primary MODEL_ID then verified fallback models on 429/5xx errors.

    Returns (result, model_id_used).
    """
    last_error = None
    models = candidate_models()
    for idx, model_id in enumerate(models):
        is_last_model = idx == len(models) - 1
        attempts = MAX_ATTEMPTS if is_last_model else FALLBACK_ATTEMPTS
        for attempt in range(attempts):
            try:
                return operation_for_model(model_id), model_id
            except Exception as error:
                last_error = error
                if not is_retryable(error):
                    raise
                # On 429 quota exhaustion, switch immediately to a fallback model
                # instead of sleeping and retrying the exhausted model.
                if is_quota_error(error) and not is_last_model:
                    break
                if attempt < attempts - 1:
                    time.sleep(BACKOFF_SECONDS[attempt])
    raise last_error
