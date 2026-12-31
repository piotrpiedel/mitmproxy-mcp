import base64

import pytest
from mitmproxy.proxy.layers.http import HttpRequestHeadersHook
from mitmproxy.test import taddons, tflow

from mitmproxy_mcp.core import server
from mitmproxy_mcp.fork import tool_overrides
from mitmproxy_mcp.fork.auth import AUTH_REJECTED_KEY, LanProxyAuth, is_local_peer


def _basic(user, password):
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _flow(peer, authorization=None):
    flow = tflow.tflow()
    flow.client_conn.peername = (peer, 50000)
    if authorization is not None:
        flow.request.headers["Proxy-Authorization"] = authorization
    return flow


@pytest.fixture
def auth():
    return LanProxyAuth("mitm", "s3cret")


@pytest.mark.parametrize(
    ("peer", "local"),
    [
        ("127.0.0.1", True),
        ("127.0.0.5", True),
        ("::1", True),
        ("::ffff:127.0.0.1", True),
        ("192.168.1.20", False),
        ("10.0.0.2", False),
        ("::ffff:192.168.1.20", False),
        ("2001:db8::1", False),
    ],
)
def test_is_local_peer(peer, local):
    assert is_local_peer(peer) is local


def test_local_client_needs_no_password(auth):
    flow = _flow("127.0.0.1")

    auth.requestheaders(flow)

    assert flow.response is None
    assert AUTH_REJECTED_KEY not in flow.metadata


def test_remote_client_without_header_gets_407(auth):
    flow = _flow("192.168.1.20")

    auth.requestheaders(flow)

    assert flow.response.status_code == 407
    assert flow.response.headers["Proxy-Authenticate"].startswith("Basic")
    assert flow.metadata[AUTH_REJECTED_KEY] is True


@pytest.mark.parametrize(
    "header",
    [
        _basic("mitm", "wrong"),
        _basic("other", "s3cret"),
        "Basic !!!not-base64",
        "Bearer s3cret",
        "",
    ],
)
def test_remote_client_with_bad_credentials_gets_407(auth, header):
    flow = _flow("192.168.1.20", header)

    auth.requestheaders(flow)

    assert flow.response.status_code == 407


def test_remote_client_with_good_credentials_passes_and_header_is_stripped(auth):
    flow = _flow("192.168.1.20", _basic("mitm", "s3cret"))

    auth.requestheaders(flow)

    assert flow.response is None
    assert "Proxy-Authorization" not in flow.request.headers


def test_password_may_contain_colon(auth):
    colon = LanProxyAuth("mitm", "a:b:c")
    flow = _flow("192.168.1.20", _basic("mitm", "a:b:c"))

    colon.requestheaders(flow)

    assert flow.response is None


def test_connect_authenticates_the_whole_connection(auth):
    connect = _flow("192.168.1.20", _basic("mitm", "s3cret"))
    auth.http_connect(connect)
    assert connect.response is None

    later = _flow("192.168.1.20")
    later.client_conn = connect.client_conn
    auth.requestheaders(later)

    assert later.response is None


def test_connect_without_credentials_gets_407(auth):
    connect = _flow("192.168.1.20")

    auth.http_connect(connect)

    assert connect.response.status_code == 407


def test_local_connect_is_not_challenged(auth):
    connect = _flow("127.0.0.1")

    auth.http_connect(connect)

    assert connect.response is None


def test_rejected_flows_are_not_recorded():
    flow = _flow("192.168.1.20")
    LanProxyAuth("mitm", "s3cret").requestheaders(flow)

    assert server.controller.recorder.scope.is_allowed(flow) is False


@pytest.mark.asyncio
async def test_loopback_start_adds_no_auth_addon(controller, unused_tcp_port):
    await tool_overrides.start_proxy(port=unused_tcp_port)

    assert controller.master.added == [controller.recorder, controller.interceptor]
    assert controller.recorder.addons == []


@pytest.mark.asyncio
async def test_lan_start_adds_auth_addon_first_and_reports_password(controller, unused_tcp_port):
    message = await tool_overrides.start_proxy(port=unused_tcp_port, host="0.0.0.0")

    user, password = controller.network.credentials
    assert isinstance(controller.recorder.addons[0], LanProxyAuth)
    assert len(password) >= 16
    assert f"(user '{user}', password '{password}'" in message


@pytest.mark.asyncio
async def test_each_lan_start_gets_a_new_password(controller, unused_tcp_port):
    await tool_overrides.start_proxy(port=unused_tcp_port, host="0.0.0.0")
    first = controller.network.credentials
    controller.running = False

    await tool_overrides.start_proxy(port=unused_tcp_port, host="0.0.0.0")

    assert controller.network.credentials != first


@pytest.mark.asyncio
async def test_mitmproxy_challenges_remote_clients_through_the_recorder(controller, unused_tcp_port):
    await tool_overrides.start_proxy(port=unused_tcp_port, host="0.0.0.0")
    flow = _flow("192.168.1.20")

    with taddons.context(controller.recorder) as context:
        context.master.addons.trigger(HttpRequestHeadersHook(flow))

    assert flow.response.status_code == 407
