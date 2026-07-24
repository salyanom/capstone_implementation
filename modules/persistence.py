from typing import Any, Dict, List, Optional, Tuple
from core.persistence.repository import PersistenceRepository

class PersistenceModule:
    """
    Legacy compatibility wrapper for Persistence.
    Delegates entirely to core.persistence.repository.PersistenceRepository.
    """
    _instance: Optional["PersistenceModule"] = None

    def __init__(self, db_path: Optional[str] = None):
        self._repo = PersistenceRepository.get_instance()

    @classmethod
    def get_instance(cls, db_path: Optional[str] = None) -> "PersistenceModule":
        if cls._instance is None:
            cls._instance = PersistenceModule(db_path)
        return cls._instance

    def register_or_get_project(self, folder_path: str) -> int:
        return self._repo.register_or_get_project(folder_path)

    def create_scan_run(self, project_id: int, file_count: int, findings_count: int = 0) -> int:
        return self._repo.create_scan_run(project_id, file_count, findings_count)

    def update_scan_findings_count(self, scan_id: int, count: int) -> None:
        return self._repo.update_scan_findings_count(scan_id, count)

    def save_vulnerabilities(self, scan_id: int, findings: List[Dict[str, Any]]) -> int:
        return self._repo.save_vulnerabilities(scan_id, findings)

    def log_scan_message(self, scan_id: int, message: str, level: str = "INFO") -> None:
        return self._repo.log_scan_message(scan_id, message, level)

    def get_scan_logs(self, scan_id: int) -> List[Dict[str, Any]]:
        return self._repo.get_scan_logs(scan_id)

    def list_projects(self) -> List[Dict[str, Any]]:
        return self._repo.list_projects()

    def list_scan_history(self, project_id: Optional[int] = None) -> List[Dict[str, Any]]:
        return self._repo.list_scan_history(project_id)

    def get_scan_vulnerabilities(self, scan_id: int) -> List[Dict[str, Any]]:
        return self._repo.get_scan_vulnerabilities(scan_id)

    def save_chat_message(self, project_id: int, question: str, answer: str, context: Optional[Dict[str, Any]] = None) -> int:
        return self._repo.save_chat_message(project_id, question, answer, context)

    def get_chat_history(self, project_id: int, limit: int = 50) -> List[Dict[str, Any]]:
        return self._repo.get_chat_history(project_id, limit)
