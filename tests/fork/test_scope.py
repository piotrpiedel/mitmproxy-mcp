import pytest
from mitmproxy import io
from mitmproxy.test.tflow import tflow

from mitmproxy_mcp.fork.scope import ScopeManager
from mitmproxy_mcp.fork.traffic_db import TrafficDB
from mitmproxy_mcp.models import ScopeConfig


def flow_to(host):
    flow = tflow(resp=True)
    flow.request.host = host
    flow.request.path = "/api/items"
    return flow


@pytest.mark.parametrize(
    ("host", "domains", "expected"),
    [
        ("example.com", ["example.com"], True),
        ("api.example.com", ["example.com"], True),
        ("API.Example.COM", ["example.com"], True),
        ("example.com.", ["example.com"], True),
        ("api.example.com", ["*.example.com"], True),
        ("api.example.com", [".example.com"], True),
        ("notexample.com", ["example.com"], False),
        ("example.com.evil.net", ["example.com"], False),
        ("api.example.org", ["api"], False),
        ("other.net", ["example.com", "other.net"], True),
        ("example.com", ["*."], False),
        ("example.com.", [""], False),
        ("example.com", [], True),
    ],
)
def test_scope_matches_domain_or_subdomain(host, domains, expected):
    scope = ScopeManager(ScopeConfig())

    scope.update_domains(domains)

    assert scope.is_allowed(flow_to(host)) is expected


def test_import_scope_uses_same_matching(tmp_path):
    capture = tmp_path / "capture.mitm"
    with open(capture, "wb") as f:
        writer = io.FlowWriter(f)
        writer.add(flow_to("api.example.com"))
        writer.add(flow_to("example.com.evil.net"))
    db = TrafficDB(str(tmp_path / "traffic.db"))

    stats = db.import_from_file(str(capture), scope=["*.example.com"])

    assert (stats["imported"], stats["skipped"]) == (1, 1)
