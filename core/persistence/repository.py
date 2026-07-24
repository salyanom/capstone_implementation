import json
import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from core.persistence.database import DatabaseConnectionPool

class PersistenceRepository:
    """Domain operations for persisting scans, vulnerabilities, and logs."""
    
    _instance: Optional["PersistenceRepository"] = None

    def __init__(self, db_pool: Optional[DatabaseConnectionPool] = None):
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
                cur.execute("SELECT id FROM projects WHERE folder_path = ?", (folder_path,))
                row = cur.fetchone()
                if row:
                    cur.execute("UPDATE projects SET last_scanned = ? WHERE id = ?", (now, row["id"]))
                    conn.commit()
                    return int(row["id"])
                cur.execute("INSERT INTO projects (folder_path, last_scanned) VALUES (?, ?)", (folder_path, now))
                conn.commit()
                return int(cur.lastrowid)

    def create_scan_run(self, project_id: int, file_count: int, findings_count: int = 0) -> int:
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
                conn.execute("UPDATE scan_runs SET findings_count = ? WHERE id = ?", (count, scan_id))
                conn.commit()

    def save_vulnerabilities(self, scan_id: int, findings: List[Dict[str, Any]]) -> int:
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
                            f.get("file_path", ""),
                            f.get("function_name", ""),
                            f.get("start_line", 0),
                            f.get("end_line", 0),
                            f.get("sink", ""),
                            f.get("severity", "Info"),
                            f.get("cwe", ""),
                            f.get("cve", ""),
                            f.get("cvss_score", 0.0),
                            f.get("cvss_vector", ""),
                            f.get("confidence", 0),
                            json.dumps(f.get("explanation_json", {})),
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

    def save_chat_message(self, project_id: int, question: str, answer: str, context: Optional[List[Dict[str, Any]]] = None) -> None:
        now = datetime.now().isoformat()
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                conn.execute(
                    "INSERT INTO chat_history (project_id, timestamp, question, answer, context_json) VALUES (?, ?, ?, ?, ?)",
                    (project_id, now, question, answer, json.dumps(context or [])),
                )
                conn.commit()

    def list_scan_history(self, project_id: int, limit: int = 50) -> List[Dict[str, Any]]:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.execute(
                    "SELECT * FROM scan_runs WHERE project_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (project_id, limit),
                )
                return [dict(r) for r in cur.fetchall()]

    def get_vulnerabilities_for_scan(self, scan_id: int) -> List[Dict[str, Any]]:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
                results = []
                for row in cur.fetchall():
                    d = dict(row)
                    if "explanation_json" in d and d["explanation_json"]:
                        try:
                            d["explanation_json"] = json.loads(d["explanation_json"])
                        except Exception:
                            pass
                    results.append(d)
                return results

    def get_chat_history(self, project_id: int, limit: int = 20) -> List[Tuple[str, str]]:
        with self.pool.get_lock():
            with self.pool.get_connection() as conn:
                cur = conn.execute(
                    "SELECT question, answer FROM chat_history WHERE project_id = ? ORDER BY timestamp ASC LIMIT ?",
                    (project_id, limit),
                )
                return [(r["question"], r["answer"]) for r in cur.fetchall()]
