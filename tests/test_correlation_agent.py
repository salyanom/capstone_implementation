import unittest
from unittest.mock import MagicMock, patch

from core.forensics.agents.correlation_agent import CorrelationAgent
from core.security_datasets.models import RetrievalQuery


class TestCorrelationAgent(unittest.TestCase):
    def setUp(self):
        self.mock_rag = MagicMock()
        self.mock_sec = MagicMock()
        self.agent = CorrelationAgent(rag_engine=self.mock_rag, security_retriever=self.mock_sec)

        self.ast_analysis = {
            "functions": [
                {
                    "function_name": "test_func",
                    "start_line": 10,
                    "end_line": 20,
                    "snippet": "void test_func() { strcpy(dest, src); }",
                    "taint_candidates": [
                        {
                            "sink": "strcpy",
                            "line_text": "strcpy(dest, src);"
                        }
                    ]
                }
            ]
        }

    def test_correlate_success(self):
        # Mock Threat Intelligence RAG
        self.mock_rag.retrieve.return_value = {
            "cwe": "CWE-120",
            "cve": "Unknown",
            "owasp_recommendation": "Use strncpy",
            "vulnerable_example": "strcpy(buf, input);"
        }

        # Mock Security Dataset Retrieval
        self.mock_sec.retrieve.return_value = [
            {
                "dataset": "PrimeVul",
                "score": 0.85,
                "payload": {
                    "cwe": "CWE-120",
                    "severity": "High",
                    "function_name": "bad_func",
                    "description": "Buffer copy without checking size",
                    "vulnerable_code": "strcpy(d, s);"
                }
            }
        ]

        result = self.agent.correlate_file_findings("test.c", "c", self.ast_analysis)

        self.assertEqual(len(result), 1)
        finding = result[0]
        self.assertEqual(finding["function_name"], "test_func")
        
        rag_ctx = finding["rag_context"]
        self.assertEqual(rag_ctx["cwe"], "CWE-120")
        
        # Verify Security Dataset Examples were appended
        self.assertIn("security_dataset_examples", rag_ctx)
        self.assertEqual(len(rag_ctx["security_dataset_examples"]), 1)
        self.assertEqual(rag_ctx["security_dataset_examples"][0]["dataset"], "PrimeVul")
        self.assertEqual(rag_ctx["security_dataset_examples"][0]["cwe"], "CWE-120")

    def test_correlate_rag_failure(self):
        # Threat Intelligence RAG raises an exception
        self.mock_rag.retrieve.side_effect = Exception("RAG Engine Offline")

        # Security Dataset Retrieval succeeds
        self.mock_sec.retrieve.return_value = []

        result = self.agent.correlate_file_findings("test.c", "c", self.ast_analysis)

        self.assertEqual(len(result), 1)
        rag_ctx = result[0]["rag_context"]
        self.assertEqual(rag_ctx["cwe"], "Unknown") # Fallback value
        self.assertEqual(rag_ctx["security_dataset_examples"], []) # Still attempted

    def test_correlate_security_retriever_failure(self):
        # Threat Intelligence RAG succeeds
        self.mock_rag.retrieve.return_value = {
            "cwe": "CWE-120"
        }

        # Security Dataset Retrieval raises an exception
        self.mock_sec.retrieve.side_effect = Exception("Qdrant Offline")

        result = self.agent.correlate_file_findings("test.c", "c", self.ast_analysis)

        self.assertEqual(len(result), 1)
        rag_ctx = result[0]["rag_context"]
        self.assertEqual(rag_ctx["cwe"], "CWE-120") 
        self.assertEqual(rag_ctx["security_dataset_examples"], []) # Gracefully handled failure


if __name__ == "__main__":
    unittest.main()
