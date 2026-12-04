"""GitHub authentication providers with strict secret masking."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from reflexiguard.core.errors import ConfigError

if TYPE_CHECKING:
    from reflexiguard.config.settings import GitHubSettings


class GitHubAuth(ABC):
    """Abstract authentication provider for GitHub REST API requests."""

    @property
    @abstractmethod
    def auth_kind(self) -> str:
        """Human-readable authentication scheme name."""

    @abstractmethod
    async def get_headers(self) -> dict[str, str]:
        """Return HTTP authorization headers without exposing secrets in logs."""

    async def refresh(self) -> None:
        """Refresh credentials if supported by the auth provider."""
        return None


class TokenAuth(GitHubAuth):
    """Personal access token / GitHub Actions token authentication."""

    def __init__(
        self,
        token: str | None = None,
        *,
        env_var: str = "GITHUB_TOKEN",
        scheme: str = "Bearer",
    ) -> None:
        resolved = token if token is not None else os.environ.get(env_var, "")
        cleaned = resolved.strip()
        if not cleaned:
            raise ConfigError(
                f"GitHub token is missing; provide token explicitly or set {env_var}.",
                code="GITHUB_TOKEN_MISSING",
            )
        self._token = cleaned
        self._env_var = env_var
        self._scheme = scheme

    @property
    def auth_kind(self) -> str:
        return "token"

    async def get_headers(self) -> dict[str, str]:
        return {"Authorization": f"{self._scheme} {self._token}"}

    def __repr__(self) -> str:
        return f"TokenAuth(kind='token', env_var={self._env_var!r}, token='***')"

    def __str__(self) -> str:
        return f"TokenAuth(env_var={self._env_var}, configured=True)"


class GitHubAppAuth(GitHubAuth):
    """Placeholder GitHub App installation authentication stub.

    Full RS256 JWT signing is intentionally deferred until App credentials
    are needed; instantiating this fails cleanly rather than leaking keys.
    """

    def __init__(
        self,
        *,
        app_id: str,
        installation_id: str,
        private_key_pem: str | None = None,
        private_key_path: str | None = None,
    ) -> None:
        self.app_id = app_id
        self.installation_id = installation_id
        self._has_pem = bool(private_key_pem)
        self.private_key_path = private_key_path

    @property
    def auth_kind(self) -> str:
        return "github_app"

    async def get_headers(self) -> dict[str, str]:
        raise ConfigError(
            "GitHubAppAuth JWT signing is not enabled in Phase 3; configure TokenAuth instead.",
            code="GITHUB_APP_UNSUPPORTED",
        )

    def __repr__(self) -> str:
        return (
            f"GitHubAppAuth(app_id={self.app_id!r}, "
            f"installation_id={self.installation_id!r}, key_configured={self._has_pem})"
        )

    def __str__(self) -> str:
        return f"GitHubAppAuth(app_id={self.app_id}, installation_id={self.installation_id})"


def resolve_github_auth(
    settings: GitHubSettings | None = None,
    *,
    token: str | None = None,
) -> GitHubAuth:
    """Resolve the active GitHubAuth provider from explicit token or settings."""
    env_var = getattr(settings, "token_env", "GITHUB_TOKEN") if settings else "GITHUB_TOKEN"
    return TokenAuth(token=token, env_var=env_var)
