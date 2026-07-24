"""Template-based retrieval document builder.

Responsible for converting a SecurityRecord into a structured text document
that will be semantically embedded. The patched code is intentionally excluded
from the embedded document — it is stored only as Qdrant payload — so that
retrieval similarity is based purely on vulnerable code patterns.
"""

from __future__ import annotations

from core.security_datasets.models import SecurityRecord

# ─── Retrieval document template ─────────────────────────────────────────────
_DOCUMENT_TEMPLATE = """\
Dataset: {dataset}
Language: {language}
CWE: {cwe}
Severity: {severity}
Description:
{description}
Vulnerable Code:
{vulnerable_code}"""


def build_retrieval_document(record: SecurityRecord) -> str:
    """Convert a SecurityRecord into a structured text for embedding.

    The template excludes patched_code so the embedding captures the
    vulnerability signature, not the fix. The fix remains available in
    the Qdrant payload after retrieval.
    """
    return _DOCUMENT_TEMPLATE.format(
        dataset=record.dataset,
        language=record.language,
        cwe=record.cwe,
        severity=record.severity,
        description=record.description or "No description available.",
        vulnerable_code=record.vulnerable_code,
    )


def build_query_document(
    code: str,
    language: str = "",
    function_name: str = "",
    dangerous_calls: list[str] | None = None,
) -> str:
    """Build a query document for retrieval from user-provided context.

    Mirrors the structure of the retrieval document template to maximize
    cosine similarity with relevant stored records.
    """
    parts = []
    if language:
        parts.append(f"Language: {language}")
    if function_name:
        parts.append(f"Function: {function_name}")
    if dangerous_calls:
        parts.append(f"Dangerous Calls: {', '.join(dangerous_calls)}")
    parts.append(f"Vulnerable Code:\n{code}")
    return "\n".join(parts)
