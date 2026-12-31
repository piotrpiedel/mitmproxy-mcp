import json

import pytest

from mitmproxy_mcp.core import server
from mitmproxy_mcp.fork import browser


class FakePopen:
    pid = 4242

    def __init__(self, command):
        self.command = command

    def poll(self):
        return None


@pytest.fixture
def launched(monkeypatch):
    processes = []

    def fake_popen(command, **kwargs):
        processes.append(FakePopen(command))
        return processes[-1]

    monkeypatch.setattr(browser, "_find_chrome", lambda: "/usr/bin/chrome")
    monkeypatch.setattr(browser.subprocess, "Popen", fake_popen)
    return processes


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("host", "proxy"),
    [("127.0.0.1", "http://127.0.0.1:9123"), ("::", "http://[::1]:9123")],
)
async def test_routes_through_the_running_proxy(controller, launched, tmp_path, host, proxy):
    controller.running = True
    controller.port = 9123
    controller.network.host = host

    report = json.loads(
        await browser.launch_chrome_with_proxy(url="https://example.com", profile=str(tmp_path))
    )

    assert launched[0].command == [
        "/usr/bin/chrome",
        f"--proxy-server={proxy}",
        f"--user-data-dir={tmp_path}",
        *browser.CHROME_FLAGS,
        "--ignore-certificate-errors",
        "https://example.com",
    ]
    assert report["proxy"] == proxy
    assert server.controller.browser_process is launched[0]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url",
    ["--renderer-cmd-prefix=/bin/sh", "file:///etc/hostname", "https://", "example.com", "http://["],
)
async def test_rejects_anything_but_web_addresses(controller, launched, url):
    controller.running = True

    report = json.loads(await browser.launch_chrome_with_proxy(url=url))

    assert report == {"error": browser.INVALID_URL}
    assert await browser.browse_with_proxy(url) == browser.INVALID_URL
    assert launched == []


@pytest.mark.asyncio
async def test_browser_stays_closed_when_the_proxy_cannot_start(controller, launched):
    controller.default_host = "0.0.0.0"
    controller.allow_remote_bind = False

    report = json.loads(await browser.launch_chrome_with_proxy())
    browse_report = await browser.browse_with_proxy("https://example.com")

    assert report["error"].startswith("The proxy is not running, so the browser was not started.")
    assert browse_report == report["error"]
    assert launched == []


@pytest.mark.asyncio
async def test_starts_the_proxy_with_the_configured_defaults(controller, launched, unused_tcp_port):
    controller.default_port = unused_tcp_port

    report = json.loads(await browser.launch_chrome_with_proxy())

    assert controller.running
    assert report["proxy"] == f"http://127.0.0.1:{unused_tcp_port}"
