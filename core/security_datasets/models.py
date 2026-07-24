"""Data models for the Security Dataset pipeline."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any


@dataclass
class SecurityRecord:
    """Universal schema for every ingested security example, regardless of source.

    Fields are intentionally generic so the model can represent Juliet test cases,
    PrimeVul entries, BigVul commits, Devign samples, ExploitDB entries, or any
    future dataset without schema changes.
    """

    dataset: str
    language: str
    cwe: str
    severity: str
    description: str
    vulnerable_code: str
    patched_code: str | None = None
    function_name: str = ""
    dangerous_calls: list[str] = field(default_factory=list)
    source_url: str = ""
    dataset_version: str = "1.0"
    metadata: dict[str, Any] = field(default_factory=dict)
    content_hash: str = ""

    def __post_init__(self) -> None:
        if not self.content_hash and self.vulnerable_code:
            self.content_hash = hashlib.sha256(
                self.vulnerable_code.encode("utf-8", errors="ignore")
            ).hexdigest()

    @property
    def id(self) -> str:
        """Deterministic identifier derived from content hash."""
        return self.content_hash


@dataclass
class RetrievalQuery:
    """Structured query object for the semantic retriever.

    Accepts richer context than bare code so the Validation Agent can pass
    dangerous_calls, function_name, etc. without changing the API later.
    """

    code: str
    language: str = ""
    dangerous_calls: list[str] = field(default_factory=list)
    function_name: str = ""
    top_k: int = 5
    dataset: str | None = None
    cwe: str | None = None


@dataclass
class IngestionStats:
    """Per-dataset statistics collected during pipeline execution."""

    dataset: str = ""
    loaded: int = 0
    valid: int = 0
    invalid: int = 0
    duplicates: int = 0
    embedded: int = 0
    stored: int = 0
