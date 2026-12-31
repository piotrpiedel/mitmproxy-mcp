"""Upstream's controller and recorder extended with the fork's state."""

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Callable, Dict, Iterator, Optional

from ..core import server
from ..core.recorder import TrafficRecorder
from .network import ProxyNetwork
from .scope import ScopeManager

BodySource = Callable[[str], Optional[str]]
_PREVIEW_SOURCE: ContextVar[Optional[BodySource]] = ContextVar("preview_source", default=None)


@contextmanager
def response_preview_from(source: BodySource) -> Iterator[None]:
    """Make upstream tools read `source(flow_id)` instead of the 2000-character preview."""
    token = _PREVIEW_SOURCE.set(source)
    try:
        yield
    finally:
        _PREVIEW_SOURCE.reset(token)


class ForkRecorder(TrafficRecorder):
    def __init__(self, scope: ScopeManager) -> None:
        super().__init__(scope)
        # mitmproxy registers these together with the recorder, on every start.
        self.addons: list = []

    def get_flow_detail(self, flow_id: str) -> Optional[Dict[str, Any]]:
        detail = super().get_flow_detail(flow_id)
        source = _PREVIEW_SOURCE.get()
        if source and detail and detail.get("response"):
            body = source(flow_id)
            if body:
                detail["response"]["body_preview"] = body
        return detail


class ForkController(server.MitmController):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.scope_manager = ScopeManager(self.scope_config)
        self.recorder = ForkRecorder(self.scope_manager)
        self.network = ProxyNetwork()
        self.browser_process: Any = None

    async def start(
        self, port: int = 8080, host: str = "127.0.0.1", *args: Any, **kwargs: Any
    ) -> str:
        if not self.running:
            self.recorder.addons = self.network.open(host, server._is_loopback_host(host))
        return await super().start(port, host, *args, **kwargs)
