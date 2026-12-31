# Fork extensions

This fork adds features to [snapspecter/mitmproxy-mcp](https://github.com/snapspecter/mitmproxy-mcp).
Its code lives in `src/mitmproxy_mcp/fork/` and its tests in `tests/fork/`. Upstream files stay as they
are, except for the entry point in `pyproject.toml`:

```toml
mitmproxy-mcp = "mitmproxy_mcp.fork.server:start"
```

`python -m mitmproxy_mcp.core.server` still runs plain upstream: no fork tools and no LAN password.

## What gets replaced

`fork.server` imports upstream's server and swaps these names. A name that upstream no longer has
raises an error at start.

| Upstream | Replacement |
|:---------|:------------|
| `core.recorder.TrafficDB` | `fork.traffic_db.TrafficDB`, swapped in `fork/__init__.py` |
| `core.server.MitmController` and `controller` | `fork.controller.ForkController` with `ForkRecorder` |
| `core.server.AsyncSession` | `fork.server.proxied_session`: replays go to the listen address |

`fork/tool_overrides.py` registers these tools again, with the parameters of the upstream function:

| Tool | Addition |
|:-----|:---------|
| `start_proxy` | the LAN password in the reply, not in the logged message |
| `set_scope` | tool description |
| `extract_from_flow` | full response body, non-ASCII text kept as is |
| `extract_session_variable` | full response body |
| `get_flow_schema` | full response body; schema of a top-level array |
| `fuzz_endpoint` | baseline length of the full response |
| `load_traffic_file` | rewritten, not wrapped: allows the import directories |

`fork/analysis.py` and `fork/browser.py` add the tools listed under "Additional tools".

## Sync with upstream

The fork is one commit on top of upstream, so a sync replays only that commit:

```bash
git fetch upstream
git switch main
git rebase upstream/main
uv run --extra dev python -m pytest
git push --force-with-lease origin main
```

- A conflict can only come from the entry point line in `pyproject.toml`.
- `test_upstream_load_traffic_file_is_unchanged` fails when upstream changes `load_traffic_file`. Carry the
  change over to `fork/tool_overrides.py` and put the new hash into `tests/fork/test_overrides.py`.
- Do not use "Sync fork" with "Discard commits" on GitHub: it removes the fork's commit from `main`.

## Traffic database

Captured traffic is stored in `~/.local/share/mitmproxy-mcp/traffic.db` (or under
`$XDG_DATA_HOME`), whatever directory the server starts in. Only the owner can read the file.
Set `MITMPROXY_MCP_DB` to use a different one, e.g. one database per project. In the examples
`~/mitmproxy-mcp` is the clone of this fork. `uvx mitmproxy-mcp` would not run this clone but a package from PyPI.

```bash
claude mcp add mitmproxy-mcp -e MITMPROXY_MCP_DB=~/data/project-a.db -- uv run --directory ~/mitmproxy-mcp mitmproxy-mcp
```

The root `conftest.py` points this variable at a temporary file, so tests never clear real traffic.

## Import directories

`load_traffic_file` reads files from the working directory of the server. Set
`MITMPROXY_MCP_IMPORT_DIR` to allow other directories instead, separated by `:` (`;` on Windows):

```bash
claude mcp add mitmproxy-mcp -e MITMPROXY_MCP_IMPORT_DIR=~/captures:~/lab-data -- uv run --directory ~/mitmproxy-mcp mitmproxy-mcp
```

A file that is missing or cannot be parsed is reported before existing traffic is cleared.

## Use from other machines

`start_proxy(host="0.0.0.0")` lets other machines, e.g. a phone, use the proxy. Upstream requires
`--allow-remote-bind` or `MITMPROXY_ALLOW_REMOTE_BIND` for that. The fork also adds a password:

- The user is `mitm`. The password is random, new on every start and returned by `start_proxy`,
  so it also appears in the logs of the MCP client. After `--auto-start` call `start_proxy` to get it.
- Clients on other machines get `407 Proxy Authentication Required` until they send it.
  Rejected requests are not recorded.
- Clients on this machine need no password.

## Scope

Each domain of `set_scope` and of the `scope` argument of `load_traffic_file` covers its subdomains:
`example.com` matches `api.example.com`, but not `notexample.com`. `*.example.com` means the same.

## Additional tools

| Tool | Purpose |
|:-----|:--------|
| `launch_chrome_with_proxy(url, profile, ignore_cert_errors)` | open the installed Chrome through the proxy |
| `close_browser()` | close that Chrome |
| `browse_with_proxy(url, ...)` | open a page in Playwright Chromium and count the captured flows |
| `get_response_body(flow_id, json_path, max_chars)` | full response body instead of a 2000-character preview |
| `get_api_summary(domain, content_type, min_calls)` | one entry per endpoint, without headers |
| `diff_responses(flow_id_a, flow_id_b, json_path)` | structural differences between two responses |
| `infer_response_schema(flow_id, max_depth, sample_values)` | nested JSON schema with sample values |

The browser tools start the proxy when needed and open only `http://` and `https://` addresses.
