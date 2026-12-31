"""Upstream's traffic database with a private file, closed connections and safe imports."""

from contextlib import AbstractContextManager
from sqlite3 import Connection
from typing import Any, Dict, List, Optional

from ..core.recorder import TrafficDB as UpstreamTrafficDB
from .imports import check_capture_file
from .scope import expand_domains
from .storage import open_connection, prepare_db


class TrafficDB(UpstreamTrafficDB):
    def __init__(self, db_path: Optional[str] = None) -> None:
        super().__init__(prepare_db(db_path))

    def _get_conn(self) -> AbstractContextManager[Connection]:
        return open_connection(self.db_path)

    def import_from_file(
        self, file_path: str, append: bool = False, scope: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        check_capture_file(file_path)
        return super().import_from_file(file_path, append, expand_domains(scope or []))

    def get_response_body(self, flow_id: str) -> Optional[str]:
        """Full body; upstream's flow details carry only a 2000-character preview."""
        with self._get_conn() as conn:
            row = conn.execute(
                "SELECT response_body FROM flows WHERE id = ?", (flow_id,)
            ).fetchone()
        return row[0] if row else None

    def get_response_size(self, flow_id: str) -> Optional[int]:
        with self._get_conn() as conn:
            row = conn.execute("SELECT size FROM flows WHERE id = ?", (flow_id,)).fetchone()
        return row[0] if row else None
