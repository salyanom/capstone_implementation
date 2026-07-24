"""High-level semantic retrieval API for security examples."""

from __future__ import annotations

import os
from typing import Any

from core.security_datasets.document_builder import build_query_document
from core.security_datasets.embedder import EmbeddingService
from core.security_datasets.models import RetrievalQuery
from core.security_datasets.qdrant_store import SecurityExamplesStore


class SecurityExampleRetriever:
    """Provides semantic retrieval of similar security examples from Qdrant.

    Accepts a RetrievalQuery object (or convenience keyword arguments) and
    returns the Top-K most similar records ordered by cosine similarity.
    """

    def __init__(self, storage_path: str | None = None):
        if storage_path is None:
            root = os.path.dirname(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            )
            storage_path = os.path.join(root, "qdrant_storage")

        self._embedder = EmbeddingService()
        self._store = SecurityExamplesStore(
            storage_path=storage_path,
            dimension=self._embedder.embedding_dimension,
        )

    def retrieve(self, query: RetrievalQuery) -> list[dict[str, Any]]:
        """Execute a structured retrieval query.

        Args:
            query: A RetrievalQuery with code, language, and optional filters.

        Returns:
            List of dicts with 'score', 'payload', and 'dataset' keys,
            ordered by descending similarity score.
        """
        doc = build_query_document(
            code=query.code,
            language=query.language,
            function_name=query.function_name,
            dangerous_calls=query.dangerous_calls or None,
        )

        query_vector = self._embedder.encode_query(doc)

        return self._store.search(
            query_vector=query_vector,
            top_k=query.top_k,
            language=query.language or None,
            dataset=query.dataset,
            cwe=query.cwe,
        )

    def retrieve_similar_examples(
        self,
        code: str,
        language: str = "",
        top_k: int = 5,
        dataset: str | None = None,
        cwe: str | None = None,
    ) -> list[dict[str, Any]]:
        """Convenience method — wraps arguments into a RetrievalQuery.

        This is the simplest entry point for callers that don't need the
        full RetrievalQuery flexibility.
        """
        query = RetrievalQuery(
            code=code,
            language=language,
            top_k=top_k,
            dataset=dataset,
            cwe=cwe,
        )
        return self.retrieve(query)
