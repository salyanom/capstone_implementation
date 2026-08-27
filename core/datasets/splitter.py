"""Group-based deterministic splitting to prevent data leakage."""

from __future__ import annotations

import random
from typing import Any

from core.security_datasets.models import SecurityRecord


class DatasetSplitter:
    """Splits records into train, eval, test based on leakage-safe groups."""

    def __init__(self, train_ratio: float = 0.9, eval_ratio: float = 0.05, seed: int = 42):
        self.train_ratio = train_ratio
        self.eval_ratio = eval_ratio
        self.test_ratio = 1.0 - train_ratio - eval_ratio
        self.seed = seed
        self._rng = random.Random(self.seed)
        
    def _get_group_key(self, record: SecurityRecord) -> str:
        """Derive the deterministic group key for a record."""
        # 1. Highest priority: commit_id (cross-repository safe)
        commit_id = record.metadata.get("commit_id")
        project = record.metadata.get("project", "")
        if commit_id:
            return f"{project}:{commit_id}"
            
        # 2. Fallback: filename
        filename = record.metadata.get("filename")
        if filename:
            return f"file:{filename}"
            
        # 3. Fallback: content hash (single-function grouping)
        return f"hash:{record.content_hash}"

    def split(self, records: list[SecurityRecord]) -> dict[str, list[SecurityRecord]]:
        """Group records and distribute groups into splits."""
        
        # Group records by their key
        groups: dict[str, list[SecurityRecord]] = {}
        for record in records:
            key = self._get_group_key(record)
            if key not in groups:
                groups[key] = []
            groups[key].append(record)
            
        # Shuffle group keys deterministically
        group_keys = list(groups.keys())
        self._rng.shuffle(group_keys)
        
        # Calculate split indices based on number of GROUPS, not records.
        # This ensures ratios apply roughly to diversity, though record counts may drift slightly.
        num_groups = len(group_keys)
        train_end = int(num_groups * self.train_ratio)
        eval_end = train_end + int(num_groups * self.eval_ratio)
        
        train_groups = group_keys[:train_end]
        eval_groups = group_keys[train_end:eval_end]
        test_groups = group_keys[eval_end:]
        
        splits: dict[str, list[SecurityRecord]] = {
            "train": [],
            "eval": [],
            "test": [],
        }
        
        for k in train_groups:
            splits["train"].extend(groups[k])
        for k in eval_groups:
            splits["eval"].extend(groups[k])
        for k in test_groups:
            splits["test"].extend(groups[k])
            
        return splits
