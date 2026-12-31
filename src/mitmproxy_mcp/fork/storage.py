"""Where the traffic database lives, who may read it and how connections are closed."""

import os
import sqlite3
from contextlib import closing, contextmanager
from typing import Iterator, Optional

DB_PATH_ENV = "MITMPROXY_MCP_DB"
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def default_db_path() -> str:
    """Resolve the database path: $MITMPROXY_MCP_DB, else the XDG data directory.

    Never relative to the working directory: `uv run --directory` and test runs would
    otherwise share (and clear) the same file.
    """
    explicit = os.environ.get(DB_PATH_ENV)
    if explicit:
        return os.path.expanduser(explicit)
    data_home = os.environ.get("XDG_DATA_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "share"
    )
    return os.path.join(data_home, "mitmproxy-mcp", "traffic.db")


def prepare_db(db_path: Optional[str] = None) -> str:
    """Create the database file readable by its owner only and return its path."""
    path = db_path or default_db_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), mode=PRIVATE_DIR_MODE, exist_ok=True)
    # Captured traffic holds cookies and tokens. SQLite gives its -wal and -shm files
    # the mode of the database, so the mode is set before the first connection.
    os.close(os.open(path, os.O_RDWR | os.O_CREAT, PRIVATE_FILE_MODE))
    os.chmod(path, PRIVATE_FILE_MODE)
    with closing(sqlite3.connect(path)) as conn:
        # WAL lets the proxy thread write flows while tools read them.
        conn.execute("PRAGMA journal_mode=WAL")
    return path


@contextmanager
def open_connection(path: str) -> Iterator[sqlite3.Connection]:
    """Commit and close; `with sqlite3.connect(...)` alone never closes the connection."""
    with closing(sqlite3.connect(path, check_same_thread=False)) as conn, conn:
        yield conn
