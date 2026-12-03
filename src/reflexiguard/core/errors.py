"""Typed exception hierarchy for ReflexiGuard V2."""

from __future__ import annotations


class ReflexiGuardError(Exception):
    """Base error for all domain, infrastructure, and validation failures."""

    code: str = "REFLEXIGUARD_ERROR"
    retryable: bool = False

    def __init__(
        self, message: str, *, code: str | None = None, retryable: bool | None = None
    ) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code
        if retryable is not None:
            self.retryable = retryable


class ConfigError(ReflexiGuardError):
    code = "CONFIG_ERROR"


class DeadlineExceededError(ReflexiGuardError):
    code = "DEADLINE_EXCEEDED"


class ResourceAdmissionError(ReflexiGuardError):
    code = "RESOURCE_ADMISSION_DENIED"


class GitHubAPIError(ReflexiGuardError):
    code = "GITHUB_API_ERROR"


class GitHubRateLimitError(GitHubAPIError):
    code = "GITHUB_RATE_LIMIT"
    retryable = True


class ScannerError(ReflexiGuardError):
    code = "SCANNER_ERROR"


class LLMError(ReflexiGuardError):
    code = "LLM_ERROR"


class LLMTransientError(LLMError):
    code = "LLM_TRANSIENT_ERROR"
    retryable = True


class LLMTimeoutError(LLMError):
    code = "LLM_TIMEOUT"


class LLMResponseFormatError(LLMError):
    code = "LLM_RESPONSE_FORMAT_ERROR"


class ValidationFailureError(ReflexiGuardError):
    code = "VALIDATION_ERROR"


class CacheIntegrityError(ReflexiGuardError):
    code = "CACHE_INTEGRITY_ERROR"
