"""Qdrant collection manager for the security_examples collection.

Uses qdrant-client in local/embedded mode (no server required) to keep
the project self-contained for dissertation reproducibility.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from qdrant_client import QdrantClient
from qdrant_client.models import (
    Distance,
    FieldCondition,
    Filter,
    MatchValue,
    PointStruct,
    VectorParams,
)

from core.security_datasets.models import SecurityRecord

COLLECTION_NAME = "security_examples"
SCHEMA_VERSION = "1.0"


class SecurityExamplesStore:
    """Manages the dedicated Qdrant collection for security dataset examples."""

    def __init__(self, storage_path: str = "./qdrant_storage", dimension: int = 384):
        self._client = QdrantClient(path=storage_path)
        self._dimension = dimension

    def create_collection_if_missing(self) -> bool:
        """Create the collection only if it does not already exist.

        Returns True if the collection was created, False if it already existed.
        """
        collections = self._client.get_collections().collections
        existing_names = {c.name for c in collections}

        if COLLECTION_NAME in existing_names:
            return False

        self._client.create_collection(
            collection_name=COLLECTION_NAME,
            vectors_config=VectorParams(
                size=self._dimension,
                distance=Distance.COSINE,
            ),
        )
        return True

    def reset_collection(self) -> None:
        """Delete and recreate the collection. Only used with --reset flag."""
        if self._client.collection_exists(COLLECTION_NAME):
            self._client.delete_collection(COLLECTION_NAME)

        self._client.create_collection(
            collection_name=COLLECTION_NAME,
            vectors_config=VectorParams(
                size=self._dimension,
                distance=Distance.COSINE,
            ),
        )

    def upsert_batch(
        self,
        records: list[SecurityRecord],
        vectors: Any,
        batch_size: int = 100,
    ) -> int:
        """Upsert records and their vectors into the collection.

        Returns the total number of points upserted.
        """
        now = datetime.now().isoformat()
        total = 0

        for start in range(0, len(records), batch_size):
            end = min(start + batch_size, len(records))
            batch_records = records[start:end]
            batch_vectors = vectors[start:end]

            points = []
            for i, record in enumerate(batch_records):
                payload = {
                    "id": record.id,
                    "dataset": record.dataset,
                    "dataset_version": record.dataset_version,
                    "language": record.language,
                    "cwe": record.cwe,
                    "severity": record.severity,
                    "description": record.description,
                    "vulnerable_code": record.vulnerable_code,
                    "patched_code": record.patched_code or "",
                    "function_name": record.function_name,
                    "dangerous_calls": record.dangerous_calls,
                    "source_url": record.source_url,
                    "content_hash": record.content_hash,
                    "ingested_at": now,
                    "schema_version": SCHEMA_VERSION,
                    "metadata": record.metadata,
                }
                points.append(
                    PointStruct(
                        id=str(uuid.uuid4()),
                        vector=batch_vectors[i].tolist(),
                        payload=payload,
                    )
                )

            self._client.upsert(collection_name=COLLECTION_NAME, points=points)
            total += len(points)

        return total

    def search(
        self,
        query_vector: Any,
        top_k: int = 5,
        language: str | None = None,
        dataset: str | None = None,
        cwe: str | None = None,
    ) -> list[dict[str, Any]]:
        """Search the collection with optional payload filters.

        Returns a list of dicts with 'score', 'payload', and 'dataset' keys.
        """
        conditions = []
        if language:
            conditions.append(
                FieldCondition(key="language", match=MatchValue(value=language))
            )
        if dataset:
            conditions.append(
                FieldCondition(key="dataset", match=MatchValue(value=dataset))
            )
        if cwe:
            conditions.append(
                FieldCondition(key="cwe", match=MatchValue(value=cwe))
            )

        query_filter = Filter(must=conditions) if conditions else None

        query_vec = (
            query_vector.tolist()
            if hasattr(query_vector, "tolist")
            else query_vector
        )

        response = self._client.query_points(
            collection_name=COLLECTION_NAME,
            query=query_vec,
            limit=top_k,
            query_filter=query_filter,
        )

        results: list[dict[str, Any]] = []
        for point in response.points:
            results.append(
                {
                    "score": round(point.score, 4),
                    "payload": point.payload,
                    "dataset": point.payload.get("dataset", ""),
                }
            )
        return results

    def collection_size(self) -> int:
        """Return the number of points in the collection, or 0 if missing."""
        try:
            info = self._client.get_collection(COLLECTION_NAME)
            return info.points_count or 0
        except Exception:
            return 0
