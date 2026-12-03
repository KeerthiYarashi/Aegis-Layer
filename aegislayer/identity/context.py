from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from aegislayer.contracts import OrgPrincipal
from aegislayer.errors import OrgContextError

_principal_var: ContextVar[OrgPrincipal | None] = ContextVar("aegis_principal", default=None)


def get_current_principal() -> OrgPrincipal | None:
    return _principal_var.get()


def require_principal() -> OrgPrincipal:
    principal = _principal_var.get()
    if principal is None:
        raise OrgContextError("Missing verified OrgPrincipal in active request context.")
    return principal


@contextmanager
def bind_principal(principal: OrgPrincipal) -> Iterator[None]:
    token = _principal_var.set(principal)
    try:
        yield
    finally:
        _principal_var.reset(token)
