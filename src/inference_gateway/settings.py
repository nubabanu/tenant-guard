# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

from __future__ import annotations

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Configuration from ``GATEWAY_*`` environment variables (the Helm chart sets them)."""

    model_config = SettingsConfigDict(env_prefix="GATEWAY_", extra="ignore")

    # OIDC / Keycloak
    oidc_issuer: str = "http://localhost:8080/realms/tenant-guard"
    oidc_audience: str = "inference-gateway"
    oidc_jwks_url: str | None = None
    """Defaults to Keycloak's ``{issuer}/protocol/openid-connect/certs``."""
    oidc_role_client: str = "inference-gateway"
    oidc_tenant_claim: str = "tenant_id"
    jwks_ttl_seconds: float = 300.0
    jwks_min_refresh_seconds: float = 10.0
    token_leeway_seconds: float = 30.0
    oidc_introspection_url: str | None = None
    """RFC 7662 endpoint. Unset skips the revocation check. Tests point this at a double."""
    oidc_introspection_client_id: str | None = None
    oidc_introspection_client_secret: SecretStr | None = None

    # PostgreSQL (the application role, never a superuser: superusers skip RLS)
    database_url: str = "postgresql+asyncpg://tg_app:tg_app@localhost:5432/tenant_guard"
    database_pool_size: int = 10

    # Redis rate limit (per tenant); empty URL turns rate limiting off
    redis_url: str | None = "redis://localhost:6379/0"
    rate_limit_capacity: float = 60.0
    rate_limit_per_second: float = 1.0

    # Upstream OpenAI-compatible inference server and its client-credentials login
    upstream_url: str = "http://localhost:8001"
    upstream_token_url: str | None = None
    upstream_client_id: str | None = None
    upstream_client_secret: SecretStr | None = None
    upstream_timeout_seconds: float = 60.0
    models: list[str] = Field(default_factory=lambda: ["fake-small", "fake-large"])

    # OpenTelemetry tracing, off by default. The exporter reads the standard
    # OTEL_EXPORTER_OTLP_ENDPOINT / OTEL_EXPORTER_OTLP_HEADERS variables.
    otel_enabled: bool = False
    otel_service_name: str = "inference-gateway"

    @property
    def jwks_url(self) -> str:
        return self.oidc_jwks_url or self.oidc_issuer.rstrip("/") + "/protocol/openid-connect/certs"
