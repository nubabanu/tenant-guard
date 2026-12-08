# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Exceptions raised by tenant_guard.

Every rejection carries a machine-readable reason so that callers (and the
measurement scripts) can tell *why* a token was refused, not only that it was.
"""

from __future__ import annotations

from enum import StrEnum


class RejectReason(StrEnum):
    MALFORMED = "malformed"
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"
    UNKNOWN_KEY = "unknown_key"
    BAD_SIGNATURE = "bad_signature"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    BAD_ISSUER = "bad_issuer"
    BAD_AUDIENCE = "bad_audience"
    BAD_TOKEN_TYPE = "bad_token_type"
    MISSING_CLAIM = "missing_claim"
    MISSING_TENANT = "missing_tenant"
    MISSING_TOKEN = "missing_token"
    JWKS_UNAVAILABLE = "jwks_unavailable"
    REVOKED = "revoked"
    INTROSPECTION_UNAVAILABLE = "introspection_unavailable"


class TenantGuardError(Exception):
    """Base class for all errors raised by this library."""


class AuthenticationError(TenantGuardError):
    """The request carries no usable identity (HTTP 401)."""

    def __init__(self, reason: RejectReason, detail: str = "") -> None:
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason
        self.detail = detail


class IdentityProviderUnavailable(AuthenticationError):
    """Signing keys or token introspection could not be completed (HTTP 503)."""

    def __init__(self, detail: str = "", *, reason: RejectReason = RejectReason.JWKS_UNAVAILABLE) -> None:
        super().__init__(reason, detail)


class PermissionDenied(TenantGuardError):
    """The identity is known but lacks a permission (HTTP 403)."""

    def __init__(self, missing: frozenset[str]) -> None:
        super().__init__("missing permission: " + ", ".join(sorted(missing)))
        self.missing = missing


class TenantContextError(TenantGuardError):
    """A tenant-scoped database operation ran without a tenant bound to the session."""


class CrossTenantWriteError(TenantGuardError):
    """An ORM flush tried to write a row that belongs to a different tenant."""
