"""Devign dataset adapter."""

from __future__ import annotations

import json
import os

from typing import Iterable

from core.security_datasets.loaders.base import BaseDatasetLoader
from core.security_datasets.models import SecurityRecord


class DevignLoader(BaseDatasetLoader):
    """Loads Devign records from a JSONL file."""

    def __init__(self, data_dir: str):
        self._path = os.path.join(data_dir, "security_datasets", "devign_sample.jsonl")

    @property
    def dataset_name(self) -> str:
        return "Devign"

    @property
    def dataset_version(self) -> str:
        return "2019.1"

    def load_stream(self) -> Iterable[SecurityRecord]:
        try:
            from datasets import load_dataset
        except ImportError:
            print("[DevignLoader] Hugging Face 'datasets' not installed. Skipping.")
            return

        ds = load_dataset("DetectVul/devign", split="train", streaming=True)
        
        for item in ds:
            # Devign is binary-labeled (1=vulnerable, 0=clean)
            if item.get("target", 1) == 0:
                continue

            code = item.get("func", "")
            if not code or len(code.strip()) < 15:
                continue

            yield SecurityRecord(
                dataset=self.dataset_name,
                dataset_version=self.dataset_version,
                language="C",  # Devign is mostly C/C++
                cwe="Unknown",
                severity="Medium",
                description="Devign labeled vulnerable function",
                vulnerable_code=code.strip(),
                patched_code=None,
                source_url="",
                metadata={
                    "project": item.get("project", ""),
                    "commit_id": item.get("commit_id", ""),
                },
            )
