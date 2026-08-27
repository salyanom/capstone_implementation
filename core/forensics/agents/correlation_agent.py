import logging
from typing import Any

from core.rag.engine import RAGEngine
from core.security_datasets.retrieval import SecurityExampleRetriever
from core.security_datasets.models import RetrievalQuery


class CorrelationAgent:
    """Agent responsible for correlating AST findings with threat intelligence and security dataset examples."""

    def __init__(self, rag_engine: RAGEngine | None = None, security_retriever: SecurityExampleRetriever | None = None):
        self.rag_engine = rag_engine or RAGEngine()
        
        # Initialize SecurityExampleRetriever safely
        try:
            self.security_retriever = security_retriever or SecurityExampleRetriever()
        except Exception as e:
            logging.warning(f"[CorrelationAgent] Failed to initialize SecurityExampleRetriever: {e}")
            self.security_retriever = None

    def correlate_file_findings(self, file_path: str, lang_id: str, ast_analysis: dict[str, Any]) -> list[dict[str, Any]]:
        """Process AST findings and retrieve matching context from both RAG sources."""
        funcs = ast_analysis.get("functions", [])
        correlated = []

        for func in funcs:
            func_name = func.get("function_name", "unknown")
            candidates = func.get("taint_candidates", [])
            for c in candidates:
                # 1. Threat Intelligence KB
                rag_ctx = {}
                try:
                    rag_ctx = self.rag_engine.retrieve(c, lang_id)
                except Exception as e:
                    logging.warning(f"[CorrelationAgent] Threat Intelligence RAG failed: {e}")
                    rag_ctx = {
                        "cwe": "Unknown",
                        "cve": "Unknown",
                        "vulnerable_example": "",
                        "owasp_recommendation": "Sanitize inputs and validate untrusted boundaries.",
                        "references": [],
                        "top_matches": []
                    }

                # 2. Security Dataset KB
                security_dataset_examples = []
                if self.security_retriever:
                    try:
                        sink = c.get("sink", "")
                        line_text = c.get("line_text", "")
                        
                        # Only query if we have some code context
                        if sink or line_text:
                            query = RetrievalQuery(
                                code=line_text,
                                language=lang_id,
                                dangerous_calls=[sink] if sink else [],
                                function_name=func_name,
                                cwe=rag_ctx.get("cwe") if rag_ctx.get("cwe") != "Unknown" else None,
                                top_k=3
                            )
                            results = self.security_retriever.retrieve(query)
                            
                            for res in results:
                                payload = res.get("payload", {})
                                security_dataset_examples.append({
                                    "dataset": res.get("dataset", ""),
                                    "score": round(res.get("score", 0), 4),
                                    "cwe": payload.get("cwe", "Unknown"),
                                    "severity": payload.get("severity", "Unknown"),
                                    "function_name": payload.get("function_name", ""),
                                    "description": payload.get("description", ""),
                                    "vulnerable_code": payload.get("vulnerable_code", "")
                                })
                    except Exception as e:
                        logging.warning(f"[CorrelationAgent] Security Dataset Retrieval failed: {e}")

                rag_ctx["security_dataset_examples"] = security_dataset_examples

                correlated.append({
                    "file_path": file_path,
                    "language": lang_id,
                    "function_name": func_name,
                    "start_line": c.get("line_number", func.get("start_line", 1)),
                    "end_line": c.get("line_number", func.get("end_line", 1)),
                    "sink": c.get("sink"),
                    "sources_in_scope": c.get("sources_in_scope", []),
                    "line_text": c.get("line_text", func.get("snippet", "")),
                    "is_sanitized": c.get("is_sanitized", False),
                    "full_snippet": func.get("snippet", ""),
                    "snippet": func.get("snippet", ""),
                    "taint_candidate": c,
                    "rag_context": rag_ctx
                })
        return correlated
