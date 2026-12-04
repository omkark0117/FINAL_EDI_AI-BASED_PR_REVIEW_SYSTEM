"""Abstract LLMProvider contract and local model/health dataclasses."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from reflexiguard.core.deadline import Deadline
from reflexiguard.core.models import LLMRequest, LLMResult


@dataclass(frozen=True, slots=True)
class InstalledModelInfo:
    """Metadata for a locally available Ollama model tag."""

    name: str
    size_bytes: int = 0
    digest: str = ""
    parameter_size: str = ""
    quantization_level: str = ""
    family: str = ""


@dataclass(frozen=True, slots=True)
class OllamaHealth:
    """Health and residency snapshot for the local Ollama daemon."""

    reachable: bool
    base_url: str
    configured_model: str
    model_installed: bool
    installed_models: tuple[str, ...] = ()
    resident_models: tuple[str, ...] = ()
    gpu_active: bool = False
    error: str | None = None


class LLMProvider(ABC):
    """Canonical abstraction for local Reviewer-LLM execution."""

    @property
    @abstractmethod
    def provider_name(self) -> str:
        """Short identifier for logging and telemetry."""

    @abstractmethod
    async def health_check(
        self,
        *,
        model: str | None = None,
        deadline: Deadline | None = None,
    ) -> OllamaHealth:
        """Check local daemon reachability, model availability, and resident models."""

    @abstractmethod
    async def list_models(self, *, deadline: Deadline | None = None) -> list[InstalledModelInfo]:
        """List locally installed models without auto-downloading anything."""

    @abstractmethod
    async def generate(
        self,
        request: LLMRequest,
        *,
        deadline: Deadline | None = None,
    ) -> LLMResult:
        """Execute a bounded structured LLM generation call."""

    @abstractmethod
    async def repair_json(
        self,
        request: LLMRequest,
        *,
        malformed_text: str,
        error_hint: str,
        deadline: Deadline | None = None,
    ) -> LLMResult:
        """Perform at most one bounded JSON repair attempt on malformed output."""

    @abstractmethod
    async def unload_model(self, model: str, *, deadline: Deadline | None = None) -> None:
        """Explicitly release a resident model from memory if supported."""

    @abstractmethod
    async def aclose(self) -> None:
        """Release underlying HTTP/network client resources cleanly."""
