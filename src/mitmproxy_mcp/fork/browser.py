"""Browser tools: real Chrome and Playwright Chromium routed through the proxy."""

import asyncio
import json
import os
import shutil
import subprocess
from typing import List, Optional
from urllib.parse import urlparse

# Read `server.controller` at call time: server.start() replaces the controller.
from ..core import server

DEFAULT_PROFILE = "~/.chrome-mitm-profile"
CHROME_SEARCH_PATHS = [
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/opt/google/chrome/chrome",
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    "/snap/bin/chromium",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
]
CHROME_FLAGS = [
    "--no-first-run",
    "--no-default-browser-check",
    "--start-maximized",
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-backgrounding-occluded-windows",
]
INVALID_URL = "Invalid URL: only absolute http:// and https:// addresses are allowed."
PLAYWRIGHT_MISSING = "Playwright browser binaries not found. Run: playwright install chromium"


def _find_chrome() -> Optional[str]:
    for path in CHROME_SEARCH_PATHS:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return shutil.which("google-chrome") or shutil.which("chromium")


def _is_web_url(url: str) -> bool:
    """Reject Chrome switches (`--renderer-cmd-prefix=...`) and local `file:` pages."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


async def _proxy_start_error() -> Optional[str]:
    """Start the proxy when needed; return the reason when it still does not run."""
    if server.controller.running:
        return None
    message = await server.start_proxy()
    if server.controller.running:
        server.logger.info("browser_autostarted_proxy")
        return None
    return f"The proxy is not running, so the browser was not started. {message}"


def _local_proxy_url() -> str:
    return server.controller.network.local_url(server.controller.port)


def _start_chrome(command: List[str]) -> subprocess.Popen:
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    server.controller.browser_process = process
    server.logger.info("chrome_launched", pid=process.pid)
    return process


@server.mcp.tool()
async def launch_chrome_with_proxy(
    url: str = "",
    profile: str = "",
    ignore_cert_errors: bool = True,
) -> str:
    """
    Launch the system's real Chrome/Chromium browser with traffic routed through mitmproxy.
    Opens a visible browser window — you (or the user) interact with it normally,
    and all HTTP/HTTPS traffic is captured for analysis.
    Starts the proxy automatically if it is not already running.
    Call close_browser() when done.

    Deprecated when the browser-session-mcp server is available: prefer its
    browser_launch(proxy_url="http://127.0.0.1:<port from start_proxy>", ca_mode="spki").
    It trusts only the mitmproxy CA instead of disabling certificate checks, applies
    stealth patches, and returns a session_id for scripted navigation. This tool stays
    for setups without that server.

    Args:
        url: http(s) URL to open on launch (empty = blank tab)
        profile: Custom Chrome profile directory (default: ~/.chrome-mitm-profile)
        ignore_cert_errors: Skip TLS cert verification for mitmproxy CA (default True)
    """
    running = server.controller.browser_process
    if running and running.poll() is None:
        return json.dumps({"error": "Browser already running. Call close_browser() first."})
    if url and not _is_web_url(url):
        return json.dumps({"error": INVALID_URL})
    chrome = _find_chrome()
    if not chrome:
        return json.dumps({"error": "Chrome/Chromium not found. Install Google Chrome."})
    start_error = await _proxy_start_error()
    if start_error:
        return json.dumps({"error": start_error})

    profile_dir = profile or os.path.expanduser(DEFAULT_PROFILE)
    command = [chrome, f"--proxy-server={_local_proxy_url()}", f"--user-data-dir={profile_dir}"]
    command += CHROME_FLAGS
    if ignore_cert_errors:
        command.append("--ignore-certificate-errors")
    if url:
        command.append(url)
    process = _start_chrome(command)

    launched = {
        "chrome": chrome,
        "pid": process.pid,
        "proxy": _local_proxy_url(),
        "profile": profile_dir,
        "message": "Chrome launched with proxy. Browse normally — all traffic is captured. "
        "Call close_browser() when done.",
    }
    return json.dumps(launched, indent=2)


@server.mcp.tool()
async def close_browser() -> str:
    """
    Close the Chrome browser that was launched by launch_chrome_with_proxy.
    """
    process = server.controller.browser_process
    if not process:
        return "No browser was launched by this session."
    if process.poll() is not None:
        server.controller.browser_process = None
        return "Browser already closed."

    try:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    except Exception as e:
        return f"Error closing browser: {e}"

    server.controller.browser_process = None
    server.logger.info("chrome_closed")
    return "Browser closed."


@server.mcp.tool()
async def browse_with_proxy(
    url: str,
    wait_for: str = "networkidle",
    timeout_ms: int = 15000,
    headless: bool = True,
    extra_wait_ms: int = 3000,
) -> str:
    """
    Open a URL in a Playwright Chromium browser routed through the mitmproxy proxy.
    All HTTP/HTTPS traffic is captured and available via get_traffic_summary / get_api_patterns.
    Starts the proxy automatically if it is not already running.
    Requires Playwright browsers: run 'playwright install chromium' once before first use.

    Args:
        url: http(s) URL to open
        wait_for: Navigation end condition — 'networkidle', 'load', or 'domcontentloaded'
        timeout_ms: Navigation timeout in milliseconds (default 15000)
        headless: Run the browser without a visible window (default True)
        extra_wait_ms: Additional wait after page load for JS-triggered fetches (default 3000)
    """
    if not _is_web_url(url):
        return INVALID_URL
    try:
        from playwright.async_api import async_playwright
    except ImportError:
        return "playwright is not installed. Run: playwright install chromium"
    start_error = await _proxy_start_error()
    if start_error:
        return start_error

    before = _count_flows()
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=headless,
                proxy={"server": _local_proxy_url()},
                args=["--ignore-certificate-errors"],
            )
            context = await browser.new_context(ignore_https_errors=True)
            page = await context.new_page()
            try:
                await page.goto(url, wait_until=wait_for, timeout=timeout_ms)
            except Exception:
                # networkidle timeout is normal for SPAs with polling — not a hard failure
                pass
            if extra_wait_ms > 0:
                await asyncio.sleep(extra_wait_ms / 1000)
            await browser.close()
    except Exception as e:
        err = str(e)
        if "Executable doesn't exist" in err or "playwright install" in err.lower():
            return PLAYWRIGHT_MISSING
        return f"Browser error: {err}"

    return _browse_report(url, _count_flows() - before)


def _count_flows() -> int:
    with server.controller.recorder.db._get_conn() as conn:
        return conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]


def _browse_report(url: str, flows_captured: int) -> str:
    domain = urlparse(url).netloc
    report = {
        "url": url,
        "proxy": _local_proxy_url(),
        "flows_captured": flows_captured,
        "next_steps": [
            f"get_api_patterns(domain='{domain}')",
            "get_traffic_summary(limit=20)",
            f"export_openapi_spec(domain='{domain}')",
            "generate_scraper_code(flow_ids='...')",
        ],
    }
    return json.dumps(report, indent=2)
