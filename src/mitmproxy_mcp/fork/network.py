"""Where the proxy listens, how local clients reach it and what LAN clients must send."""

import secrets
from typing import List, Optional, Tuple

from .auth import LanProxyAuth

LAN_USER = "mitm"
PASSWORD_BYTES = 18


class ProxyNetwork:
    """Listen address of the running proxy and the password that protects it on a network."""

    def __init__(self) -> None:
        self.host = "127.0.0.1"
        self.credentials: Optional[Tuple[str, str]] = None

    def open(self, host: str, is_loopback: bool) -> List[LanProxyAuth]:
        """Remember the address and return the addons the proxy needs to listen on it.

        Beyond loopback that is a check of a new random password.
        """
        self.host = host
        self.credentials = None
        if is_loopback:
            return []
        self.credentials = (LAN_USER, secrets.token_urlsafe(PASSWORD_BYTES))
        return [LanProxyAuth(*self.credentials)]

    def local_url(self, port: int) -> str:
        """URL a client on this machine uses to reach the proxy, whatever host it listens on."""
        host = self.host
        if host in ("", "0.0.0.0"):
            host = "127.0.0.1"
        elif host == "::":
            # asyncio binds IPv6 sockets as v6-only, so 127.0.0.1 would not reach it.
            host = "::1"
        if ":" in host:
            host = f"[{host}]"
        return f"http://{host}:{port}"

    def lan_notice(self, is_running: bool, port: int) -> str:
        """Text for the reply of start_proxy; empty when the proxy listens on loopback only.

        It holds the password, so it must not become part of a message that is logged.
        """
        if not is_running or not self.credentials:
            return ""
        user, password = self.credentials
        return (
            f". Warning: listening on {self.host or 'all interfaces'} makes the proxy reachable"
            " from the network. Clients on other machines must send proxy credentials"
            f" (user '{user}', password '{password}', new on every start); clients on this"
            f" machine need none and keep using {self.local_url(port)}."
        )
