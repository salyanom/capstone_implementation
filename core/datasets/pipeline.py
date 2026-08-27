"""Orchestrator for offline dataset preparation."""

from __future__ import annotations

import json
import os
from collections import Counter
from typing import Any
from itertools import islice

from core.datasets.formatter import TaskFormatter
from core.datasets.manifest import DatasetManifest
from core.datasets.quality import DatasetDeduplicator, DatasetQualityFilter, QualityOutcome
from core.datasets.splitter import DatasetSplitter
from core.security_datasets.loaders.base import BaseDatasetLoader
from core.security_datasets.loaders.bigvul import BigVulLoader
from core.security_datasets.loaders.devign import DevignLoader
from core.security_datasets.loaders.juliet import JulietLoader
from core.security_datasets.loaders.primevul import PrimeVulLoader
from core.security_datasets.models import SecurityRecord
from core.security_datasets.preprocess import extract_metadata, normalize_record


class OfflineDatasetPipeline:
    """End-to-end pipeline for generating offline fine-tuning datasets."""

    def __init__(self, root_dir: str, output_dir: str, seed: int = 42):
        self.root_dir = root_dir
        self.knowledge_dir = os.path.join(root_dir, "knowledge")
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        
        self.quality_filter = DatasetQualityFilter()
        self.deduplicator = DatasetDeduplicator()
        self.splitter = DatasetSplitter(seed=seed)
        self.formatter = TaskFormatter()
        
        self.manifest = DatasetManifest(random_seed=seed)
        
        # Initialize canonical loaders
        self.loaders: dict[str, BaseDatasetLoader] = {
            "Juliet": JulietLoader(self.knowledge_dir),
            "PrimeVul": PrimeVulLoader(self.root_dir),
            "BigVul": BigVulLoader(self.root_dir),
            "Devign": DevignLoader(self.root_dir),
        }

    def _track_record_stats(self, record: SecurityRecord) -> None:
        """Update manifest distributions for a single accepted record."""
        self.manifest.source_distribution[record.dataset] = self.manifest.source_distribution.get(record.dataset, 0) + 1
        self.manifest.language_distribution[record.language] = self.manifest.language_distribution.get(record.language, 0) + 1
        
        cwe = record.cwe or "Unknown"
        self.manifest.cwe_distribution[cwe] = self.manifest.cwe_distribution.get(cwe, 0) + 1

    def generate(self, limits: dict[str, int] | None = None) -> None:
        """Execute the generation pipeline."""
        limits = limits or {}
        self.manifest.limits_applied = limits
        
        all_valid_records: list[SecurityRecord] = []
        
        print("[OfflinePipeline] Starting data ingestion...")
        for name, loader in self.loaders.items():
            self.manifest.source_datasets.append(name)
            limit = limits.get(name)
            
            stream = loader.load_stream()
            if limit:
                stream = islice(stream, limit)
                
            for record in stream:
                self.manifest.records_loaded += 1
                
                # 1. Canonical Normalization (from core.security_datasets)
                record = normalize_record(record)
                record = extract_metadata(record)
                
                # 2. Quality Validation
                quality_res = self.quality_filter.evaluate(record)
                if quality_res.outcome == QualityOutcome.REJECT:
                    self.manifest.records_rejected += 1
                    continue
                elif quality_res.outcome == QualityOutcome.WARN:
                    self.manifest.records_warned += 1
                    
                # 3. Deduplication
                if self.deduplicator.is_duplicate(record):
                    self.manifest.duplicates_removed += 1
                    continue
                    
                # Record is valid and unique
                self._track_record_stats(record)
                all_valid_records.append(record)
                
        print(f"[OfflinePipeline] Ingested {len(all_valid_records)} unique valid records.")
        
        # 4. Leakage-safe Group Splitting
        print("[OfflinePipeline] Performing leakage-safe grouped split...")
        splits = self.splitter.split(all_valid_records)
        
        # 5 & 6. Format and Write
        print(f"[OfflinePipeline] Formatting tasks and writing to {self.output_dir}...")
        for split_name in ["train", "eval", "test"]:
            filepath = os.path.join(self.output_dir, f"{split_name}.jsonl")
            count = 0
            
            with open(filepath, "w", encoding="utf-8") as out:
                for record in splits[split_name]:
                    examples = self.formatter.format_all_possible(record)
                    for ex in examples:
                        # Determine task type
                        task = "binary"
                        if "vulnerability" in ex["messages"][1]["content"]:
                            task = "detection"
                        elif "Here is the secured version" in ex["messages"][1]["content"]:
                            task = "patch"
                            
                        self.manifest.task_distribution[task] = self.manifest.task_distribution.get(task, 0) + 1
                        
                        out.write(json.dumps(ex, ensure_ascii=False) + "\n")
                        count += 1
                        
            if split_name == "train":
                self.manifest.train_count = count
            elif split_name == "eval":
                self.manifest.eval_count = count
            elif split_name == "test":
                self.manifest.test_count = count
                
        # 7. Write Manifest
        manifest_path = os.path.join(self.output_dir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as out:
            out.write(self.manifest.to_json())
            
        print(f"[OfflinePipeline] Done! Generated {self.manifest.train_count} train examples.")
        print(f"[OfflinePipeline] Manifest written to {manifest_path}")
