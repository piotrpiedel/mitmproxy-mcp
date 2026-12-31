import pytest
from structlog.testing import capture_logs

from mitmproxy_mcp.core import server
from mitmproxy_mcp.fork import tool_overrides
from mitmproxy_mcp.fork.network import ProxyNetwork


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", "http://127.0.0.1:9123"),
        ("0.0.0.0", "http://127.0.0.1:9123"),
        ("", "http://127.0.0.1:9123"),
        ("::", "http://[::1]:9123"),
        ("::1", "http://[::1]:9123"),
        ("192.168.1.5", "http://192.168.1.5:9123"),
        ("localhost", "http://localhost:9123"),
    ],
)
def test_local_url_reaches_proxy_on_any_listen_host(host, expected):
    network = ProxyNetwork()
    network.host = host

    assert network.local_url(9123) == expected


@pytest.mark.asyncio
async def test_start_proxy_on_loopback_gives_no_warning(controller, unused_tcp_port):
    message = await tool_overrides.start_proxy(port=unused_tcp_port)

    assert message == f"Started proxy on port {unused_tcp_port}"


@pytest.mark.asyncio
async def test_start_proxy_on_all_interfaces_warns(controller, unused_tcp_port):
    message = await tool_overrides.start_proxy(port=unused_tcp_port, host="0.0.0.0")

    assert controller.master.options.listen_host == "0.0.0.0"
    assert "Warning: listening on 0.0.0.0" in message
    assert f"keep using http://127.0.0.1:{unused_tcp_port}." in message


@pytest.mark.asyncio
async def test_auto_start_shows_password_in_tool_reply_but_not_in_log(controller, unused_tcp_port):
    controller.auto_start = True
    controller.default_host = "0.0.0.0"
    controller.default_port = unused_tcp_port

    with capture_logs() as logs:
        async with server._lifespan(server.mcp):
            message = await tool_overrides.start_proxy()

    _, password = controller.network.credentials
    assert password in message
    assert password not in str(logs)


@pytest.mark.asyncio
async def test_failed_start_does_not_announce_a_password(controller):
    controller.allow_remote_bind = False
    controller.network.credentials = ("mitm", "from-earlier-start")

    message = await tool_overrides.start_proxy(host="0.0.0.0")

    assert "from-earlier-start" not in message
