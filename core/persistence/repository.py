import json
import os
from datetime import datetime
from typing import Any, Optional

from core.persistence.database import DatabaseConnectionPool


class PersistenceRepository:
    """Domain operations for persisting scans, vulnerabilities, and logs."""

    _instance: Optional["PersistenceRepository"] = None

    def __init__(self, db_pool: DatabaseConnectionPool | None = None):
        self.pool = db_pool or DatabaseConnectionPool.get_instance()

    @classmethod
    def get_instance(cls) -> "PersistenceRepository":
        if cls._instance is None:
            cls._instance = PersistenceRepository()
        return cls._instance

    def register_or_get_project(self, folder_path: str) -> int:
        folder_path = os.path.abspath(folder_path)
        now = datetime.now().isoformat()
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "SELECT id FROM projects WHERE folder_path = ?", (folder_path,)
                )
                row = cur.fetchone()
                if row:
                    cur.execute(
                        "UPDATE projects SET last_scanned = ? WHERE id = ?",
                        (now, row["id"]),
                    )
                    conn.commit()
                    return int(row["id"])
                cur.execute(
                    "INSERT INTO projects (folder_path, last_scanned) VALUES (?, ?)",
                    (folder_path, now),
                )
                conn.commit()
                return int(cur.lastrowid)

    def create_scan_run(
        self, project_id: int, file_count: int, findings_count: int = 0
    ) -> int:
        now = datetime.now().isoformat()
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO scan_runs (project_id, timestamp, file_count, findings_count) VALUES (?, ?, ?, ?)",
                    (project_id, now, file_count, findings_count),
                )
                conn.commit()
                return int(cur.lastrowid)

    def update_scan_findings_count(self, scan_id: int, count: int) -> None:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                conn.execute(
                    "UPDATE scan_runs SET findings_count = ? WHERE id = ?",
                    (count, scan_id),
                )
                conn.commit()

    def save_vulnerabilities(self, scan_id: int, findings: list[dict[str, Any]]) -> int:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                saved = 0
                for f in findings:
                    cur.execute(
                        """INSERT INTO vulnerabilities (
                            scan_id, file_path, function_name, start_line, end_line, sink,
                            severity, cwe, cve, cvss_score, cvss_vector, confidence,
                            explanation_json, patch_diff, patched_snippet
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            scan_id,
                            f.get("file_path", "unknown"),
                            f.get("function_name", "unknown"),
                            f.get("start_line", 1),
                            f.get("end_line", 1),
                            f.get("sink", "unknown"),
                            f.get("severity", "High"),
                            f.get("cwe", "Unknown"),
                            f.get("cve", "Unknown"),
                            float(f.get("cvss_score", 7.5)),
                            f.get("cvss_vector", ""),
                            int(f.get("confidence", 65)),
                            json.dumps(
                                f.get("explanation_json", {}), ensure_ascii=False
                            ),
                            f.get("patch_diff", ""),
                            f.get("patched_snippet", ""),
                        ),
                    )
                    saved += 1
                conn.commit()
                return saved

    def log_scan_message(self, scan_id: int, message: str, level: str = "INFO") -> None:
        now = datetime.now().isoformat()
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                conn.execute(
                    "INSERT INTO scan_logs (scan_id, timestamp, level, message) VALUES (?, ?, ?, ?)",
                    (scan_id, now, level, message),
                )
                conn.commit()

    def get_scan_logs(self, scan_id: int) -> list[dict[str, Any]]:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM scan_logs WHERE scan_id = ? ORDER BY id ASC",
                    (scan_id,),
                )
                return [dict(row) for row in cur.fetchall()]

    def list_projects(self) -> list[dict[str, Any]]:
        with self.pool.get_lock(), self.pool.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT * FROM projects ORDER BY last_scanned DESC")
            return [dict(row) for row in cur.fetchall()]

    def list_scan_history(self, project_id: int | None = None) -> list[dict[str, Any]]:
        with self.pool.get_lock(), self.pool.get_connection() as conn:
            cur = conn.cursor()
            if project_id is not None:
                cur.execute(
                    """SELECT s.*, p.folder_path FROM scan_runs s
                        JOIN projects p ON s.project_id = p.id
                        WHERE s.project_id = ? ORDER BY s.timestamp DESC""",
                    (project_id,),
                )
            else:
                cur.execute("""SELECT s.*, p.folder_path FROM scan_runs s
                        JOIN projects p ON s.project_id = p.id
                        ORDER BY s.timestamp DESC""")
            return [dict(row) for row in cur.fetchall()]

    def get_scan_vulnerabilities(self, scan_id: int) -> list[dict[str, Any]]:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM vulnerabilities WHERE scan_id = ? ORDER BY cvss_score DESC, confidence DESC",
                    (scan_id,),
                )
                results = []
                for row in cur.fetchall():
                    item = dict(row)
                    try:
                        item["explanation_json"] = json.loads(item["explanation_json"])
                    except Exception:
                        item["explanation_json"] = {}
                    results.append(item)
                return results

    def save_chat_message(
        self,
        project_id: int,
        question: str,
        answer: str,
        context: dict[str, Any] | None = None,
    ) -> int:
        now = datetime.now().isoformat()
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "INSERT INTO chat_history (project_id, timestamp, question, answer, context_json) VALUES (?, ?, ?, ?, ?)",
                    (
                        project_id,
                        now,
                        question,
                        answer,
                        json.dumps(context or {}, ensure_ascii=False),
                    ),
                )
                conn.commit()
                return int(cur.lastrowid)

    def get_chat_history(
        self, project_id: int, limit: int = 50
    ) -> list[dict[str, Any]]:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM chat_history WHERE project_id = ? ORDER BY id DESC LIMIT ?",
                    (project_id, limit),
                )
                results = []
                for row in cur.fetchall():
                    item = dict(row)
                    try:
                        item["context_json"] = json.loads(
                            item.get("context_json") or "{}"
                        )
                    except Exception:
                        item["context_json"] = {}
                    results.append(item)
                return list(reversed(results))
