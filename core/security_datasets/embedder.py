"""Embedding service with caching and dynamic dimension detection.

This module is a pure text-to-vector service. It does not construct documents —
that responsibility belongs to document_builder.py. It delegates to the existing
EmbeddingGenerator from core.knowledge.embeddings.
"""

from __future__ import annotations

import hashlib
import os

import numpy as np

from core.knowledge.embeddings.embedding_generator import EmbeddingGenerator


class EmbeddingService:
    """Thin wrapper around EmbeddingGenerator with caching and dimension discovery."""

    def __init__(self, cache_dir: str | None = None):
        self._generator = EmbeddingGenerator()
        self._cache_dir = cache_dir
        if self._cache_dir:
            os.makedirs(self._cache_dir, exist_ok=True)

    @property
    def embedding_dimension(self) -> int:
        """Discover the embedding dimension dynamically from the model.

        This avoids hardcoding 384 so that swapping to bge-large or any
        other model requires zero changes to the Qdrant collection config.
        """
        probe = self._generator.encode(["dimension probe"])
        return int(probe.shape[1])

    def encode_batch(
        self,
        texts: list[str],
        content_hashes: list[str] | None = None,
    ) -> np.ndarray:
        """Encode a batch of texts into normalized vectors.

        If cache_dir is set and content_hashes are provided, cached embeddings
        are reused when the content hash hasn't changed, providing a significant
        speedup for re-ingestion of unchanged records.
        """
        if not texts:
            return np.zeros((0, self.embedding_dimension), dtype=np.float32)

        if not self._cache_dir or not content_hashes:
            return self._generator.encode(texts)

        # Attempt cache lookup
        results = np.zeros((len(texts), self.embedding_dimension), dtype=np.float32)
        texts_to_encode: list[tuple[int, str]] = []

        for i, (text, h) in enumerate(zip(texts, content_hashes)):
            cache_path = os.path.join(self._cache_dir, f"{h}.npy")
            if os.path.exists(cache_path):
                try:
                    results[i] = np.load(cache_path)
                    continue
                except Exception:
                    pass
            texts_to_encode.append((i, text))

        if texts_to_encode:
            indices, batch_texts = zip(*texts_to_encode)
            encoded = self._generator.encode(list(batch_texts))
            for j, idx in enumerate(indices):
                results[idx] = encoded[j]
                # Save to cache
                if content_hashes:
                    cache_path = os.path.join(
                        self._cache_dir, f"{content_hashes[idx]}.npy"
                    )
                    try:
                        np.save(cache_path, encoded[j])
                    except Exception:
                        pass

        return results

    def encode_query(self, text: str) -> np.ndarray:
        """Encode a single query text into a normalized vector."""
        return self._generator.encode_query(text)
