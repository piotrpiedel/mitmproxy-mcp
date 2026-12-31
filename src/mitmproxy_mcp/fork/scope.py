"""Upstream's scope filter plus `*.` domains and skipping of rejected proxy clients."""

from typing import List

from mitmproxy import http

from ..core.scope import ScopeManager as UpstreamScopeManager
from .auth import is_rejected

MATCHES_NO_HOST = "."


def expand_domains(domains: List[str]) -> List[str]:
    """Rewrite domains so that upstream's matching accepts `*.` and hosts with a trailing dot.

    An entry without a name stays in the list as one that matches nothing: an empty list
    would mean "everything".
    """
    names = [d.lower().lstrip("*.").rstrip(".") or MATCHES_NO_HOST for d in domains]
    return names + [f"{name}." for name in names]


class ScopeManager(UpstreamScopeManager):
    def is_allowed(self, flow: http.HTTPFlow) -> bool:
        return not is_rejected(flow) and super().is_allowed(flow)

    def update_domains(self, domains: List[str]) -> None:
        super().update_domains(expand_domains(domains))
