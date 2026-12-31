"""Which capture files load_traffic_file may read, and checks made before traffic is cleared."""

import os
from pathlib import Path
from typing import List

from mitmproxy.io import FlowReader

IMPORT_DIR_ENV = "MITMPROXY_MCP_IMPORT_DIR"
CAPTURE_EXTENSIONS = (".har", ".mitm", ".flow")


def allowed_import_dirs() -> List[Path]:
    """Directories from $MITMPROXY_MCP_IMPORT_DIR (os.pathsep-separated), else the working one."""
    configured = [p for p in os.environ.get(IMPORT_DIR_ENV, "").split(os.pathsep) if p.strip()]
    if not configured:
        return [Path.cwd().resolve()]
    return [Path(p).expanduser().resolve() for p in configured]


def import_base_dir(file_path: str) -> Path:
    """Return the allowed directory that contains the file."""
    requested = Path(file_path).resolve()
    for base in allowed_import_dirs():
        if requested.is_relative_to(base):
            return base
    raise PermissionError(
        f"Security Error: Access denied to {file_path}. Path must be within an allowed import "
        f"directory ({IMPORT_DIR_ENV}, default: the working directory)."
    )


def check_capture_file(file_path: str) -> None:
    """Raise when the file is missing, has an unknown extension or cannot be parsed.

    Runs before the import clears existing traffic, so a broken file costs nothing.
    """
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    if not file_path.lower().endswith(CAPTURE_EXTENSIONS):
        raise ValueError(f"Unsupported file extension: {file_path}")
    with open(file_path, "rb") as capture:
        next(FlowReader(capture).stream(), None)
