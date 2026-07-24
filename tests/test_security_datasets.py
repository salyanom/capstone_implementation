"""Unit tests for the Phase 5A Security Dataset pipeline."""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.security_datasets.models import (
    IngestionStats,
    RetrievalQuery,
    SecurityRecord,
)
from core.security_datasets.document_builder import (
    build_query_document,
    build_retrieval_document,
)
from core.security_datasets.preprocess import (
    clean_whitespace,
    extract_metadata,
    normalize_cwe,
    normalize_language,
    normalize_severity,
    validate_record,
)


class TestSecurityRecord(unittest.TestCase):
    """Tests for the SecurityRecord dataclass."""

    def test_auto_content_hash(self):
        rec = SecurityRecord(
            dataset="Test",
            language="C",
            cwe="CWE-120",
            severity="High",
            description="Test",
            vulnerable_code="void foo() { strcpy(buf, src); }",
        )
        self.assertTrue(len(rec.content_hash) == 64)
        self.assertEqual(rec.id, rec.content_hash)

    def test_patched_code_optional(self):
        rec = SecurityRecord(
            dataset="Devign",
            language="C",
            cwe="CWE-787",
            severity="Critical",
            description="OOB write",
            vulnerable_code="arr[index] = value;",
            patched_code=None,
        )
        self.assertIsNone(rec.patched_code)

    def test_deterministic_hash(self):
        code = "void bar() { gets(buf); }"
        r1 = SecurityRecord(
            dataset="A", language="C", cwe="CWE-120",
            severity="High", description="", vulnerable_code=code,
        )
        r2 = SecurityRecord(
            dataset="B", language="C", cwe="CWE-120",
            severity="High", description="", vulnerable_code=code,
        )
        self.assertEqual(r1.content_hash, r2.content_hash)


class TestRetrievalQuery(unittest.TestCase):
    """Tests for the RetrievalQuery dataclass."""

    def test_defaults(self):
        q = RetrievalQuery(code="strcpy(buf, src);")
        self.assertEqual(q.top_k, 5)
        self.assertEqual(q.language, "")
        self.assertIsNone(q.dataset)
        self.assertIsNone(q.cwe)

    def test_full_query(self):
        q = RetrievalQuery(
            code="strcpy(buf, src);",
            language="C",
            dangerous_calls=["strcpy"],
            function_name="copy_name",
            top_k=3,
            dataset="Juliet",
            cwe="CWE-120",
        )
        self.assertEqual(q.function_name, "copy_name")
        self.assertEqual(q.dangerous_calls, ["strcpy"])


class TestPreprocessing(unittest.TestCase):
    """Tests for normalization, validation, and deduplication."""

    def test_normalize_language(self):
        self.assertEqual(normalize_language("c"), "C")
        self.assertEqual(normalize_language("cpp"), "C++")
        self.assertEqual(normalize_language("Python"), "Python")
        self.assertEqual(normalize_language("JS"), "JavaScript")
        self.assertEqual(normalize_language("ts"), "TypeScript")

    def test_normalize_cwe(self):
        self.assertEqual(normalize_cwe("120"), "CWE-120")
        self.assertEqual(normalize_cwe("CWE-78"), "CWE-78")
        self.assertEqual(normalize_cwe("cwe-134"), "CWE-134")
        self.assertEqual(normalize_cwe(""), "Unknown")
        self.assertEqual(normalize_cwe("unknown"), "Unknown")

    def test_normalize_severity(self):
        self.assertEqual(normalize_severity("critical"), "Critical")
        self.assertEqual(normalize_severity("HIGH"), "High")
        self.assertEqual(normalize_severity("moderate"), "Medium")
        self.assertEqual(normalize_severity("info"), "Info")

    def test_clean_whitespace(self):
        text = "line1\r\nline2\r\n\r\n\r\nline3"
        cleaned = clean_whitespace(text)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n\n\n", cleaned)

    def test_extract_metadata(self):
        rec = SecurityRecord(
            dataset="Test", language="C", cwe="CWE-120", severity="High",
            description="Test", vulnerable_code="void foo() { strcpy(buf, src); gets(line); }",
        )
        result = extract_metadata(rec)
        self.assertEqual(result.function_name, "foo")
        self.assertIn("strcpy", result.dangerous_calls)
        self.assertIn("gets", result.dangerous_calls)

    def test_validate_record_valid(self):
        rec = SecurityRecord(
            dataset="Test", language="C", cwe="CWE-120", severity="High",
            description="Test", vulnerable_code="void foo() { strcpy(buf, src); }",
        )
        self.assertTrue(validate_record(rec))

    def test_validate_record_too_short(self):
        rec = SecurityRecord(
            dataset="Test", language="C", cwe="CWE-120", severity="High",
            description="Test", vulnerable_code="short",
        )
        self.assertFalse(validate_record(rec))

    def test_preprocess_deduplication(self):
        from core.security_datasets.preprocess import preprocess_batch
        from core.security_datasets.models import IngestionStats
        code = "void dup_func() { strcpy(buf, src); }"
        
        batch = [
            SecurityRecord(dataset="DatasetA", language="C", cwe="CWE-120",
                            severity="High", description="A", vulnerable_code=code),
            SecurityRecord(dataset="DatasetB", language="C", cwe="CWE-120",
                            severity="High", description="B", vulnerable_code=code),
        ]
        
        stats = IngestionStats(dataset="Test")
        seen_hashes = set()
        unique = preprocess_batch(batch, stats, seen_hashes)
        
        self.assertEqual(len(unique), 1)
        self.assertEqual(stats.duplicates, 1)


class TestDocumentBuilder(unittest.TestCase):
    """Tests for retrieval document construction."""

    def test_build_retrieval_document(self):
        rec = SecurityRecord(
            dataset="PrimeVul", language="C", cwe="CWE-120", severity="High",
            description="Buffer overflow", vulnerable_code="strcpy(buf, src);",
            patched_code="strncpy(buf, src, sizeof(buf));",
        )
        doc = build_retrieval_document(rec)
        self.assertIn("Dataset: PrimeVul", doc)
        self.assertIn("Language: C", doc)
        self.assertIn("CWE: CWE-120", doc)
        self.assertIn("strcpy(buf, src);", doc)
        # Patched code must NOT be in the embedded document
        self.assertNotIn("strncpy", doc)

    def test_build_query_document(self):
        doc = build_query_document(
            code="strcpy(buf, src);", language="C",
            function_name="copy", dangerous_calls=["strcpy"],
        )
        self.assertIn("Language: C", doc)
        self.assertIn("Function: copy", doc)
        self.assertIn("Dangerous Calls: strcpy", doc)
        self.assertIn("strcpy(buf, src);", doc)


class TestEmbedder(unittest.TestCase):
    """Tests for the EmbeddingService."""

    def test_embedding_dimension(self):
        from core.security_datasets.embedder import EmbeddingService
        svc = EmbeddingService()
        dim = svc.embedding_dimension
        self.assertIsInstance(dim, int)
        self.assertGreater(dim, 0)

    def test_encode_batch(self):
        from core.security_datasets.embedder import EmbeddingService
        svc = EmbeddingService()
        vectors = svc.encode_batch(["hello world", "test code"])
        self.assertEqual(vectors.shape[0], 2)
        self.assertEqual(vectors.shape[1], svc.embedding_dimension)

    def test_encode_query(self):
        from core.security_datasets.embedder import EmbeddingService
        svc = EmbeddingService()
        vec = svc.encode_query("strcpy buffer overflow")
        self.assertEqual(len(vec), svc.embedding_dimension)


class TestQdrantStore(unittest.TestCase):
    """Tests for Qdrant collection operations."""

    def setUp(self):
        self._tmp = tempfile.mkdtemp(prefix="qdrant_test_")

    def tearDown(self):
        shutil.rmtree(self._tmp, ignore_errors=True)

    def test_create_collection_if_missing(self):
        from core.security_datasets.qdrant_store import SecurityExamplesStore
        store = SecurityExamplesStore(storage_path=self._tmp, dimension=384)
        created = store.create_collection_if_missing()
        self.assertTrue(created)
        # Second call should return False
        created2 = store.create_collection_if_missing()
        self.assertFalse(created2)

    def test_upsert_and_search(self):
        import numpy as np
        from core.security_datasets.qdrant_store import SecurityExamplesStore

        store = SecurityExamplesStore(storage_path=self._tmp, dimension=4)
        store.create_collection_if_missing()

        rec = SecurityRecord(
            dataset="Test", language="C", cwe="CWE-120", severity="High",
            description="Buffer overflow", vulnerable_code="strcpy(buf, src);",
        )
        vec = np.array([[0.5, 0.5, 0.5, 0.5]], dtype=np.float32)
        stored = store.upsert_batch([rec], vec)
        self.assertEqual(stored, 1)

        results = store.search(np.array([0.5, 0.5, 0.5, 0.5], dtype=np.float32), top_k=1)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["payload"]["cwe"], "CWE-120")

    def test_search_with_filter(self):
        import numpy as np
        from core.security_datasets.qdrant_store import SecurityExamplesStore

        store = SecurityExamplesStore(storage_path=self._tmp, dimension=4)
        store.create_collection_if_missing()

        rec_c = SecurityRecord(
            dataset="Test", language="C", cwe="CWE-120", severity="High",
            description="C vuln", vulnerable_code="strcpy(buf, src); /* C code */",
        )
        rec_py = SecurityRecord(
            dataset="Test", language="Python", cwe="CWE-78", severity="Critical",
            description="Python vuln", vulnerable_code="os.system(user_input)  # Python code",
        )
        vecs = np.array([[0.5, 0.5, 0.5, 0.5], [0.4, 0.4, 0.6, 0.6]], dtype=np.float32)
        store.upsert_batch([rec_c, rec_py], vecs)

        # Filter by language
        results = store.search(
            np.array([0.5, 0.5, 0.5, 0.5], dtype=np.float32),
            top_k=5, language="Python",
        )
        self.assertTrue(all(r["payload"]["language"] == "Python" for r in results))




class TestLoaders(unittest.TestCase):
    """Tests for individual dataset loaders."""

    def test_juliet_loader(self):
        from core.security_datasets.loaders.juliet import JulietLoader
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        loader = JulietLoader(os.path.join(root, "knowledge"))
        # we can't test stream fully without downloading from HF, so just check generator
        import types
        records_iter = loader.load_stream()
        self.assertIsInstance(records_iter, types.GeneratorType)

    def test_primevul_loader(self):
        from core.security_datasets.loaders.primevul import PrimeVulLoader
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        loader = PrimeVulLoader(os.path.join(root, "data"))
        import types
        records_iter = loader.load_stream()
        self.assertIsInstance(records_iter, types.GeneratorType)

    def test_bigvul_loader(self):
        from core.security_datasets.loaders.bigvul import BigVulLoader
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        loader = BigVulLoader(os.path.join(root, "data"))
        import types
        records_iter = loader.load_stream()
        self.assertIsInstance(records_iter, types.GeneratorType)

    def test_devign_loader(self):
        from core.security_datasets.loaders.devign import DevignLoader
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        loader = DevignLoader(os.path.join(root, "data"))
        import types
        records_iter = loader.load_stream()
        self.assertIsInstance(records_iter, types.GeneratorType)


if __name__ == "__main__":
    unittest.main()
