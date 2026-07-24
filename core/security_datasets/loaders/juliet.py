"""Juliet Test Suite dataset adapter."""

from __future__ import annotations

import json
import os
import re

from typing import Iterable

from core.security_datasets.loaders.base import BaseDatasetLoader
from core.security_datasets.models import SecurityRecord


class JulietLoader(BaseDatasetLoader):
    """Loads the NIST Juliet Test Suite from knowledge/juliet.json."""

    def __init__(self, knowledge_dir: str):
        self._knowledge_dir = knowledge_dir

    @property
    def dataset_name(self) -> str:
        return "Juliet"

    @property
    def dataset_version(self) -> str:
        return "1.3"

    def load_stream(self) -> Iterable[SecurityRecord]:
        try:
            from datasets import load_dataset
        except ImportError:
            print("[JulietLoader] Hugging Face 'datasets' not installed. Skipping.")
            return

        ds = load_dataset("LorenzH/juliet_test_suite_c_1_3", split="train", streaming=True)
        
        for item in ds:
            code = item.get("bad", "")
            if not code or len(code.strip()) < 15:
                continue

            cwe_raw = item.get("class", "Unknown")
            cwe = self._normalize_cwe(cwe_raw)

            yield SecurityRecord(
                dataset=self.dataset_name,
                dataset_version=self.dataset_version,
                language="C/C++",
                cwe=cwe,
                severity="High",
                description=f"Juliet Test Case: {cwe_raw}",
                vulnerable_code=code.strip(),
                patched_code=item.get("good", ""),
                source_url="",
                metadata={
                    "filename": item.get("filename", ""),
                    "index": item.get("index", ""),
                },
            )

    @staticmethod
    def _normalize_cwe(raw: str) -> str:
        val = str(raw).strip()
        if not val or val.lower() == "unknown":
            return "Unknown"
        if val.isdigit():
            return f"CWE-{val}"
        match = re.search(r"CWE-(\d+)", val, re.IGNORECASE)
        if match:
            return f"CWE-{match.group(1)}"
        return val
