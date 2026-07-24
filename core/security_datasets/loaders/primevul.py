"""PrimeVul dataset adapter."""

from __future__ import annotations

import json
import os

from typing import Iterable

from core.security_datasets.loaders.base import BaseDatasetLoader
from core.security_datasets.models import SecurityRecord


class PrimeVulLoader(BaseDatasetLoader):
    """Loads PrimeVul records from a JSONL file."""

    def __init__(self, data_dir: str):
        self._path = os.path.join(data_dir, "security_datasets", "primevul_sample.jsonl")

    @property
    def dataset_name(self) -> str:
        return "PrimeVul"

    @property
    def dataset_version(self) -> str:
        return "2025.1"

    def load_stream(self) -> Iterable[SecurityRecord]:
        try:
            from datasets import load_dataset
        except ImportError:
            print("[PrimeVulLoader] Hugging Face 'datasets' not installed. Skipping.")
            return

        # Using the json builder bypasses the SplitInfo metadata bug in the starsofchance repo,
        # allowing us to stream the full original dataset directly from its JSONL files!
        data_files = [
            "hf://datasets/starsofchance/PrimeVul/primevul_train.jsonl",
            "hf://datasets/starsofchance/PrimeVul/primevul_valid.jsonl",
            "hf://datasets/starsofchance/PrimeVul/primevul_test.jsonl",
        ]
        
        ds = load_dataset("json", data_files=data_files, split="train", streaming=True)
        
        for item in ds:
            # target 1 usually means vulnerable
            if item.get("target", 1) == 0:
                continue

            code = item.get("func", "")
            if not code or len(code.strip()) < 15:
                continue

            yield SecurityRecord(
                dataset=self.dataset_name,
                dataset_version=self.dataset_version,
                language="C/C++",
                cwe=item.get("cwe", "Unknown"),
                severity="High",
                description=item.get("cve_desc") or item.get("commit_message") or "",
                vulnerable_code=code.strip(),
                patched_code=None,
                source_url=item.get("commit_url") or item.get("project_url") or "",
                metadata={
                    "project": item.get("project", ""),
                    "commit_id": item.get("commit_id", ""),
                    "cve": item.get("cve", ""),
                },
            )
