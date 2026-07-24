from typing import Any, Dict, List, Optional, Tuple
from core.persistence.repository import PersistenceRepository

class PersistenceModule:
    """
    Legacy compatibility wrapper for Persistence.
    Delegates entirely to core.persistence.repository.PersistenceRepository.
    """
    _instance: Optional["PersistenceModule"] = None

    def __init__(self, db_path: Optional[str] = None):
        # db_path override is handled implicitly or can be passed to pool if really needed,
        # but the core handles it automatically.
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

    def save_chat_message(self, project_id: int, question: str, answer: str, context: Optional[List[Dict[str, Any]]] = None) -> None:
        return self._repo.save_chat_message(project_id, question, answer, context)

    def list_scan_history(self, project_id: int, limit: int = 50) -> List[Dict[str, Any]]:
        return self._repo.list_scan_history(project_id, limit)

    def get_vulnerabilities_for_scan(self, scan_id: int) -> List[Dict[str, Any]]:
        return self._repo.get_vulnerabilities_for_scan(scan_id)

    def get_chat_history(self, project_id: int, limit: int = 20) -> List[Tuple[str, str]]:
        return self._repo.get_chat_history(project_id, limit)
