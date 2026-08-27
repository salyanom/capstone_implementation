"""Quality filtering and deduplication for the offline dataset pipeline."""

from __future__ import annotations

import enum
from typing import NamedTuple

from core.security_datasets.models import SecurityRecord


class QualityOutcome(enum.Enum):
    """The outcome of a quality check on a record."""
    KEEP = "keep"
    WARN = "warn"
    REJECT = "reject"


class QualityResult(NamedTuple):
    """Result of a quality check, with a reason if rejected or warned."""
    outcome: QualityOutcome
    reason: str = ""


class DatasetQualityFilter:
    """Filters records based on code quality and metadata thresholds."""

    def __init__(self, min_code_length: int = 30, max_code_length: int = 15000):
        self.min_code_length = min_code_length
        self.max_code_length = max_code_length

    def evaluate(self, record: SecurityRecord) -> QualityResult:
        """Evaluate a single record against quality rules."""
        
        # 1. Hard Rejections
        if not record.vulnerable_code:
            return QualityResult(QualityOutcome.REJECT, "Missing vulnerable code")
            
        code_len = len(record.vulnerable_code.strip())
        if code_len < self.min_code_length:
            return QualityResult(QualityOutcome.REJECT, f"Code length {code_len} < {self.min_code_length}")

        if record.patched_code is not None:
            if not record.patched_code.strip():
                return QualityResult(QualityOutcome.REJECT, "Patched code is empty but not None")
            if record.vulnerable_code.strip() == record.patched_code.strip():
                return QualityResult(QualityOutcome.REJECT, "Vulnerable code is identical to patched code")

        # 2. Warnings
        if not record.cwe or record.cwe == "Unknown":
            return QualityResult(QualityOutcome.WARN, "Missing CWE")
            
        if not record.description:
            return QualityResult(QualityOutcome.WARN, "Missing description")

        if code_len > self.max_code_length:
            return QualityResult(QualityOutcome.WARN, f"Code length {code_len} > {self.max_code_length}")

        if code_len < 50:
            return QualityResult(QualityOutcome.WARN, f"Code unusually short ({code_len} chars)")

        # 3. Keep
        return QualityResult(QualityOutcome.KEEP)


class DatasetDeduplicator:
    """Tracks state for cross-dataset and exact deduplication."""

    def __init__(self) -> None:
        self.seen_hashes: set[str] = set()
        self.seen_commits: set[str] = set()

    def is_duplicate(self, record: SecurityRecord) -> bool:
        """Return True if this record is a duplicate."""
        if record.content_hash in self.seen_hashes:
            return True
            
        commit_id = record.metadata.get("commit_id")
        if commit_id:
            # We prefix with project name if available to avoid short commit hash collisions
            # across different repositories.
            project = record.metadata.get("project", "")
            cross_dataset_key = f"{project}:{commit_id}"
            
            if cross_dataset_key in self.seen_commits:
                return True
            self.seen_commits.add(cross_dataset_key)

        self.seen_hashes.add(record.content_hash)
        return False
