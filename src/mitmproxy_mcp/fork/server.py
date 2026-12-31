"""The fork's entry point: upstream's server with its classes and tools replaced."""

from typing import Any, Callable

from ..core import server
from . import replace_attribute
from .controller import ForkController


def proxied_session(session_class: Callable) -> Callable:
    """Send upstream's replays to the address the proxy listens on, not to a fixed 127.0.0.1."""

    def create(**kwargs: Any) -> Any:
        if "proxies" in kwargs:
            url = server.controller.network.local_url(server.controller.port)
            kwargs["proxies"] = {scheme: url for scheme in kwargs["proxies"]}
        return session_class(**kwargs)

    return create


replace_attribute(server, "MitmController", ForkController)
replace_attribute(server, "controller", ForkController())
replace_attribute(server, "AsyncSession", proxied_session(server.AsyncSession))

from . import analysis, browser, tool_overrides  # noqa: E402,F401  (registers tools)


def start() -> None:
    server.start()


if __name__ == "__main__":
    start()
