from __future__ import annotations


class AegisError(Exception):
    """Base error for AegisLayer enforcement failures."""


class OrgContextError(AegisError):
    """Raised when a trusted OrgPrincipal is missing or mismatched."""


class PolicyViolationError(AegisError):
    """Raised when an authorization or boundary policy blocks an action."""


class UnsafeDatabaseRoleError(AegisError):
    """Raised when the application DB role can bypass Row-Level Security."""


class StartupConfigurationError(AegisError):
    """Raised when protected profile startup guardrails fail."""
