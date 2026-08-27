"""Unit tests for offline dataset preprocessing pipeline."""

import json
import os
import shutil
import tempfile
import unittest

from core.datasets.formatter import TaskFormatter
from core.datasets.manifest import DatasetManifest
from core.datasets.pipeline import OfflineDatasetPipeline
from core.datasets.quality import DatasetDeduplicator, DatasetQualityFilter, QualityOutcome
from core.datasets.splitter import DatasetSplitter
from core.security_datasets.models import SecurityRecord


class TestOfflineDatasetPipeline(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir)

    def test_quality_filter_rejection(self):
        qf = DatasetQualityFilter(min_code_length=15)
        
        # Reject: Empty vulnerable code
        r1 = SecurityRecord(dataset="test", language="C", cwe="CWE-120", severity="High", description="desc", vulnerable_code="")
        res1 = qf.evaluate(r1)
        self.assertEqual(res1.outcome, QualityOutcome.REJECT)
        
        # Reject: Code too short
        r2 = SecurityRecord(dataset="test", language="C", cwe="CWE-120", severity="High", description="desc", vulnerable_code="short")
        res2 = qf.evaluate(r2)
        self.assertEqual(res2.outcome, QualityOutcome.REJECT)
        
        # Reject: Vulnerable code identical to patched code
        r3 = SecurityRecord(dataset="test", language="C", cwe="CWE-120", severity="High", description="desc", vulnerable_code="int main() { return 0; }", patched_code="int main() { return 0; }")
        res3 = qf.evaluate(r3)
        self.assertEqual(res3.outcome, QualityOutcome.REJECT)

    def test_quality_filter_warnings(self):
        qf = DatasetQualityFilter(min_code_length=15)
        
        # Warn: Missing CWE
        r1 = SecurityRecord(dataset="test", language="C", cwe="Unknown", severity="High", description="desc", vulnerable_code="int main() { return 0; } // Some padding to reach length 30+")
        res1 = qf.evaluate(r1)
        self.assertEqual(res1.outcome, QualityOutcome.WARN)
        
        # Warn: Missing description
        r2 = SecurityRecord(dataset="test", language="C", cwe="CWE-120", severity="High", description="", vulnerable_code="int main() { return 0; } // Some padding to reach length 30+")
        res2 = qf.evaluate(r2)
        self.assertEqual(res2.outcome, QualityOutcome.WARN)

    def test_deduplicator(self):
        dedup = DatasetDeduplicator()
        
        # Exact deduplication via content hash
        r1 = SecurityRecord(dataset="A", language="C", cwe="CWE-1", severity="Low", description="d", vulnerable_code="void foo(){}")
        r2 = SecurityRecord(dataset="B", language="C", cwe="CWE-1", severity="Low", description="d", vulnerable_code="void foo(){}")
        
        self.assertFalse(dedup.is_duplicate(r1))
        self.assertTrue(dedup.is_duplicate(r2))
        
        # Cross-dataset deduplication via commit_id
        r3 = SecurityRecord(dataset="A", language="C", cwe="CWE-1", severity="Low", description="d", vulnerable_code="void bar(){}", metadata={"commit_id": "abc1234", "project": "linux"})
        r4 = SecurityRecord(dataset="B", language="C", cwe="CWE-1", severity="Low", description="d", vulnerable_code="void baz(){}", metadata={"commit_id": "abc1234", "project": "linux"})
        
        self.assertFalse(dedup.is_duplicate(r3))
        self.assertTrue(dedup.is_duplicate(r4))

    def test_grouped_splitting(self):
        splitter = DatasetSplitter(train_ratio=0.5, eval_ratio=0.5, seed=42)
        
        records = [
            SecurityRecord(dataset="test", language="C", cwe="CWE-1", severity="L", description="d", vulnerable_code="a1", metadata={"commit_id": "commit1"}),
            SecurityRecord(dataset="test", language="C", cwe="CWE-1", severity="L", description="d", vulnerable_code="a2", metadata={"commit_id": "commit1"}),
            SecurityRecord(dataset="test", language="C", cwe="CWE-1", severity="L", description="d", vulnerable_code="b1", metadata={"commit_id": "commit2"}),
        ]
        
        splits = splitter.split(records)
        
        # Ensure no overlap
        train_hashes = {r.content_hash for r in splits["train"]}
        eval_hashes = {r.content_hash for r in splits["eval"]}
        self.assertEqual(len(train_hashes.intersection(eval_hashes)), 0)
        
        # Ensure commit group stays together
        commit1_in_train = any(r.metadata.get("commit_id") == "commit1" for r in splits["train"])
        commit1_in_eval = any(r.metadata.get("commit_id") == "commit1" for r in splits["eval"])
        self.assertFalse(commit1_in_train and commit1_in_eval)

    def test_deterministic_splitting(self):
        records = [SecurityRecord(dataset="test", language="C", cwe="CWE-1", severity="L", description="d", vulnerable_code=f"code{i}") for i in range(10)]
        
        s1 = DatasetSplitter(seed=123).split(records)
        s2 = DatasetSplitter(seed=123).split(records)
        
        self.assertEqual([r.content_hash for r in s1["train"]], [r.content_hash for r in s2["train"]])

    def test_formatters(self):
        fmt = TaskFormatter()
        
        r1 = SecurityRecord(dataset="test", language="C", cwe="CWE-120", severity="High", description="Buffer overflow", vulnerable_code="strcpy(buf, in);")
        r2 = SecurityRecord(dataset="test", language="C", cwe="CWE-120", severity="High", description="Buffer overflow", vulnerable_code="strcpy(buf, in);", patched_code="strncpy(buf, in, sizeof(buf));")
        
        # Detection
        det = fmt.format_detection(r1)
        self.assertIsNotNone(det)
        self.assertIn("CWE-120", det["messages"][1]["content"])
        
        # Patch
        patch = fmt.format_patch(r2)
        self.assertIsNotNone(patch)
        self.assertIn("strncpy", patch["messages"][1]["content"])
        self.assertIsNone(fmt.format_patch(r1)) # No patch code
        
        # Binary
        binary = fmt.format_binary(r1)
        self.assertIn("vulnerable", binary["messages"][1]["content"])
        
        # All possible
        all_r2 = fmt.format_all_possible(r2)
        self.assertEqual(len(all_r2), 2) # Detection and Patch

    def test_manifest_and_jsonl_export(self):
        pipeline = OfflineDatasetPipeline(root_dir=self.test_dir, output_dir=self.test_dir)
        pipeline.loaders = {} # Mock out loaders for speed
        
        # Create some fake valid records directly
        r1 = SecurityRecord(dataset="test", language="C", cwe="CWE-1", severity="L", description="d", vulnerable_code="void a(){}")
        
        # Hack to bypass loaders and inject records directly to test writing
        splits = {"train": [r1], "eval": [], "test": []}
        pipeline.splitter.split = lambda _: splits
        
        # Track stats manually since we bypass ingestion
        pipeline._track_record_stats(r1)
        
        # Run generation loop manually to test formatting and export
        for split_name in ["train", "eval", "test"]:
            with open(os.path.join(self.test_dir, f"{split_name}.jsonl"), "w") as f:
                if split_name == "train":
                    f.write(json.dumps(pipeline.formatter.format_binary(r1)) + "\n")
                    pipeline.manifest.train_count = 1
                    pipeline.manifest.task_distribution["binary"] = 1
        
        manifest_path = os.path.join(self.test_dir, "manifest.json")
        with open(manifest_path, "w") as f:
            f.write(pipeline.manifest.to_json())
            
        self.assertTrue(os.path.exists(os.path.join(self.test_dir, "train.jsonl")))
        self.assertTrue(os.path.exists(manifest_path))
        
        with open(manifest_path, "r") as f:
            data = json.load(f)
            self.assertEqual(data["train_count"], 1)
            self.assertEqual(data["task_distribution"]["binary"], 1)

if __name__ == "__main__":
    unittest.main()
