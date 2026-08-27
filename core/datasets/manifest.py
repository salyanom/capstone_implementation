"""Dataset manifest object for reproducibility and tracking."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class DatasetManifest:
    """Tracks complete provenance and statistics for a generated fine-tuning dataset."""
    dataset_version: str = "1.0"
    build_timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    random_seed: int = 42
    
    # Configuration
    source_datasets: list[str] = field(default_factory=list)
    limits_applied: dict[str, int] = field(default_factory=dict)
    
    # Counts
    records_loaded: int = 0
    records_rejected: int = 0
    records_warned: int = 0
    duplicates_removed: int = 0
    
    # Splits (counted in generated examples, not raw records)
    train_count: int = 0
    eval_count: int = 0
    test_count: int = 0
    
    # Distributions
    source_distribution: dict[str, int] = field(default_factory=dict)
    task_distribution: dict[str, int] = field(default_factory=dict)
    language_distribution: dict[str, int] = field(default_factory=dict)
    cwe_distribution: dict[str, int] = field(default_factory=dict)

    def to_json(self) -> str:
        """Serialize manifest to pretty JSON."""
        return json.dumps(asdict(self), indent=2, ensure_ascii=False)
