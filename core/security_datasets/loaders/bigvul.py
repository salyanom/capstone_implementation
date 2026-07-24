"""BigVul dataset adapter."""

from __future__ import annotations

import json
import os

from typing import Iterable

from core.security_datasets.loaders.base import BaseDatasetLoader
from core.security_datasets.models import SecurityRecord


class BigVulLoader(BaseDatasetLoader):
    """Loads BigVul records from a JSONL file."""

    def __init__(self, data_dir: str):
        self._path = os.path.join(data_dir, "security_datasets", "bigvul_sample.jsonl")

    @property
    def dataset_name(self) -> str:
        return "BigVul"

    @property
    def dataset_version(self) -> str:
        return "2024.1"

    def load_stream(self) -> Iterable[SecurityRecord]:
        try:
            from datasets import load_dataset
        except ImportError:
            print("[BigVulLoader] Hugging Face 'datasets' not installed. Skipping.")
            return

        ds = load_dataset("bstee615/bigvul", split="train", streaming=True)
        
        for item in ds:
            # According to BigVul schema: 'func_before' is vulnerable, 'func_after' is patched
            # 'vul' == 1 means it's vulnerable, but since this is a vulnerability dataset, we assume 1.
            # We'll use 'cve_id' or 'CWE ID' if present, but the schema has 'CWE ID' and 'CVE ID'.
            if item.get("vul", 1) != 1:
                continue

            code = item.get("func_before", "")
            if not code or len(code.strip()) < 15:
                continue

            yield SecurityRecord(
                dataset=self.dataset_name,
                dataset_version=self.dataset_version,
                language=item.get("lang", "C"),
                cwe=item.get("CWE ID", "Unknown"),
                severity="High", # Not provided by BigVul
                description=item.get("commit_message", ""),
                vulnerable_code=code.strip(),
                patched_code=item.get("func_after", ""),
                source_url=item.get("codeLink") or "",
                metadata={
                    "cve": item.get("CVE ID", ""),
                    "project": item.get("project", ""),
                    "commit_id": item.get("commit_id", ""),
                },
            )
