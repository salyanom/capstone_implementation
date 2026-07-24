"""Orchestration pipeline for Security Dataset ingestion.

Executes the full pipeline:
    Load → Normalize → Metadata Extract → Validate → Deduplicate
    → Build Documents → Embed → Store in Qdrant → Write Manifest
"""

from __future__ import annotations

import json
import os
from datetime import datetime
from typing import Any

from itertools import islice
import time

from core.security_datasets.document_builder import build_retrieval_document
from core.security_datasets.embedder import EmbeddingService
from core.security_datasets.models import IngestionStats, SecurityRecord
from core.security_datasets.preprocess import compute_dataset_statistics, preprocess_batch
from core.security_datasets.qdrant_store import SecurityExamplesStore
from core.security_datasets.registry import DatasetLoaderRegistry


class SecurityDatasetPipeline:
    """End-to-end pipeline: load, preprocess, embed, and store security datasets."""

    def __init__(self, root_dir: str | None = None, reset: bool = False, batch_size: int = 512, resume: bool = False, limit: int | None = None):
        if root_dir is None:
            root_dir = os.path.dirname(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            )
        self._root_dir = root_dir
        self._reset = reset
        self._batch_size = batch_size
        self._resume = resume
        self._limit = limit
        self._data_dir = os.path.join(root_dir, "data")
        self._cache_dir = os.path.join(root_dir, "cache", "embeddings")
        self._state_file = os.path.join(self._data_dir, "ingestion_state.json")

    def run(self) -> dict[str, Any]:
        """Execute the full streaming ingestion pipeline."""
        registry = DatasetLoaderRegistry(self._root_dir)
        iterables = registry.iter_all()

        store = SecurityExamplesStore(
            storage_path=os.path.join(self._root_dir, "qdrant_storage"),
            dimension=384, # Updated dynamically below
        )
        embedder = EmbeddingService(cache_dir=self._cache_dir)
        store._dimension = embedder.embedding_dimension

        if self._reset:
            print("Resetting Qdrant collection...")
            store.reset_collection()
            if os.path.exists(self._state_file):
                os.remove(self._state_file)
        else:
            if store.create_collection_if_missing():
                print("Created new Qdrant collection")

        state = self._load_state() if self._resume else {}
        
        total_stored = store.collection_size()
        stats_list: list[IngestionStats] = []
        global_seen_hashes: set[str] = set()

        start_time = time.time()
        
        for dataset_name, stream in iterables.items():
            print(f"\n[{dataset_name}] Starting ingestion...")
            stats = IngestionStats(dataset=dataset_name)
            stats_list.append(stats)
            
            # Skip previously processed if resuming
            skip_count = state.get(dataset_name, 0)
            if skip_count > 0:
                print(f"[{dataset_name}] Resuming by skipping first {skip_count} records (may take a moment to fast-forward stream)...")
                stream = islice(stream, skip_count, None)
                stats.loaded = skip_count
                
            dataset_stored_start = stats.stored

            while True:
                # Check limit
                if self._limit and stats.loaded >= self._limit:
                    print(f"[{dataset_name}] Reached limit of {self._limit}.")
                    break
                    
                # Pull batch
                batch = list(islice(stream, self._batch_size))
                if not batch:
                    break

                # Enforce limit exactly
                if self._limit and stats.loaded + len(batch) > self._limit:
                    batch = batch[:self._limit - stats.loaded]

                # Preprocess batch
                valid_records = preprocess_batch(batch, stats, global_seen_hashes)
                
                if valid_records:
                    # Build documents & embed
                    documents = [build_retrieval_document(r) for r in valid_records]
                    content_hashes = [r.content_hash for r in valid_records]
                    vectors = embedder.encode_batch(documents, content_hashes=content_hashes)
                    
                    # Upsert to Qdrant
                    upserted = store.upsert_batch(valid_records, vectors, batch_size=self._batch_size)
                    
                    stats.embedded += len(valid_records)
                    stats.stored += upserted
                    total_stored += upserted
                
                # Update state
                state[dataset_name] = stats.loaded
                self._save_state(state)
                
                # Progress
                elapsed = time.time() - start_time
                throughput = total_stored / elapsed if elapsed > 0 else 0
                print(f"\r[{dataset_name}] Processed: {stats.loaded} | Stored: {stats.stored} | Throughput: {throughput:.1f} emb/sec", end="", flush=True)

            print() # newline after progress bar
            
        # Manifest
        manifest = self._build_manifest(stats_list, embedder, total_stored, {})
        manifest_path = os.path.join(self._data_dir, "ingestion_report.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
            
        self._print_summary(stats_list, sum(s.duplicates for s in stats_list), total_stored)
        return manifest

    def _load_state(self) -> dict[str, int]:
        if os.path.exists(self._state_file):
            try:
                with open(self._state_file, "r") as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_state(self, state: dict[str, int]) -> None:
        os.makedirs(self._data_dir, exist_ok=True)
        with open(self._state_file, "w") as f:
            json.dump(state, f)

    def _build_manifest(
        self,
        stats: list[IngestionStats],
        embedder: EmbeddingService,
        total_stored: int,
        dataset_stats: dict[str, Any],
    ) -> dict[str, Any]:
        datasets_info = {}
        for s in stats:
            datasets_info[s.dataset] = {
                "loaded": s.loaded,
                "valid": s.valid,
                "duplicates_removed": s.duplicates,
                "embedded": s.embedded,
                "stored": s.stored,
            }
            
        return {
            "datasets": datasets_info,
            "embedding_model": "all-MiniLM-L6-v2",
            "embedding_dimension": embedder.embedding_dimension,
            "created_at": datetime.now().isoformat(),
            "batch_size": self._batch_size,
            "total_stored": total_stored,
        }

    def _print_summary(
        self,
        stats: list[IngestionStats],
        total_dups: int,
        total_stored: int,
    ) -> None:
        print("\n" + "=" * 50)
        print("INGESTION SUMMARY")
        print("=" * 50)
        for s in stats:
            print(f"\n{s.dataset}")
            print("-" * len(s.dataset))
            print(f"Loaded: {s.loaded:,}")
            print()
            print(f"Valid: {s.valid:,}")
            print()
            print(f"Duplicates Removed: {s.duplicates:,}")
            print()
            print(f"Embedded: {s.embedded:,}")
            print()
            print(f"Stored: {s.stored:,}")
            print()
        print(f"\nTotal duplicates removed: {total_dups:,}")
        print(f"Total stored in Qdrant: {total_stored:,}")

    @staticmethod
    def _log(step: int, total: int, message: str) -> None:
        print(f"\n[{step}/{total}] {message}")
