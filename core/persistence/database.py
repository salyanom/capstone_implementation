import os
import sqlite3
import threading
from typing import Optional

from config_manager import ConfigManager


class DatabaseConnectionPool:
    """Thread-safe SQLite connection and schema manager."""

    _instance: Optional["DatabaseConnectionPool"] = None
    _lock = threading.Lock()

    def __init__(self, db_path: str | None = None):
        self.config = ConfigManager.get_instance()
        self.root_dir = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        self.db_path = db_path or os.path.join(
            self.root_dir, self.config.get("db_path", "database/forensics_ide.db")
        )

        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

        self._db_lock = threading.Lock()
        self._init_schema()

    @classmethod
    def get_instance(cls, db_path: str | None = None) -> "DatabaseConnectionPool":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = DatabaseConnectionPool(db_path)
        return cls._instance

    def get_connection(self) -> sqlite3.Connection:
        # We retrieve the timeout from config or default to 15.0
        timeout = self.config.get("db_timeout_sec", 15.0)
        conn = sqlite3.connect(self.db_path, timeout=timeout)
        conn.row_factory = sqlite3.Row
        return conn

    def get_lock(self) -> threading.Lock:
        return self._db_lock

    def _init_schema(self) -> None:
        with self._db_lock:
            with self.get_connection() as conn:
                cur = conn.cursor()
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS projects (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        folder_path TEXT UNIQUE NOT NULL,
                        last_scanned DATETIME NOT NULL
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS scan_runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        project_id INTEGER NOT NULL,
                        timestamp DATETIME NOT NULL,
                        file_count INTEGER NOT NULL,
                        findings_count INTEGER NOT NULL,
                        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS vulnerabilities (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        file_path TEXT NOT NULL,
                        function_name TEXT NOT NULL,
                        start_line INTEGER NOT NULL,
                        end_line INTEGER NOT NULL,
                        sink TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        cwe TEXT NOT NULL,
                        cve TEXT NOT NULL,
                        cvss_score REAL NOT NULL,
                        cvss_vector TEXT NOT NULL,
                        confidence INTEGER NOT NULL,
                        explanation_json TEXT NOT NULL,
                        patch_diff TEXT,
                        patched_snippet TEXT,
                        FOREIGN KEY (scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS scan_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        scan_id INTEGER NOT NULL,
                        timestamp DATETIME NOT NULL,
                        level TEXT NOT NULL,
                        message TEXT NOT NULL,
                        FOREIGN KEY (scan_id) REFERENCES scan_runs(id) ON DELETE CASCADE
                    )
                """)
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS chat_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        project_id INTEGER NOT NULL,
                        timestamp DATETIME NOT NULL,
                        question TEXT NOT NULL,
                        answer TEXT NOT NULL,
                        context_json TEXT,
                        FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
                    )
                """)
                conn.commit()
