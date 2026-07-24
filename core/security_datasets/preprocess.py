"""Preprocessing pipeline: Normalize → Metadata Extraction → Validate → Deduplicate."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from core.security_datasets.models import IngestionStats, SecurityRecord

# ─── Language normalization map ──────────────────────────────────────────────
_LANGUAGE_MAP: dict[str, str] = {
    "c": "C",
    "cpp": "C++",
    "c++": "C++",
    "cxx": "C++",
    "python": "Python",
    "py": "Python",
    "java": "Java",
    "javascript": "JavaScript",
    "js": "JavaScript",
    "typescript": "TypeScript",
    "ts": "TypeScript",
}

# ─── Severity normalization map ──────────────────────────────────────────────
_SEVERITY_MAP: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "info": "Info",
    "informational": "Info",
}

# ─── Dangerous sink functions for metadata extraction ────────────────────────
_DANGEROUS_CALLS: set[str] = {
    "strcpy", "strcat", "sprintf", "gets", "scanf", "printf",
    "system", "exec", "popen", "eval", "memcpy", "memmove",
    "strncpy", "strtok", "realloc", "free", "malloc",
    "fgets", "fscanf", "sscanf", "vprintf", "vsprintf",
    "Runtime.exec", "ProcessBuilder", "os.system", "subprocess.call",
    "subprocess.Popen", "os.popen", "eval", "exec",
}


def normalize_language(lang: str) -> str:
    """Normalize language identifiers to consistent casing."""
    return _LANGUAGE_MAP.get(lang.lower().strip(), lang.strip())


def normalize_cwe(raw: str) -> str:
    """Normalize CWE identifiers to 'CWE-NNN' format."""
    val = str(raw).strip()
    if not val or val.lower() == "unknown":
        return "Unknown"
    if val.isdigit():
        return f"CWE-{val}"
    match = re.search(r"CWE-(\d+)", val, re.IGNORECASE)
    if match:
        return f"CWE-{match.group(1)}"
    return val


def normalize_severity(raw: str) -> str:
    """Normalize severity strings to one of: Critical, High, Medium, Low, Info."""
    return _SEVERITY_MAP.get(raw.lower().strip(), "Medium")


def clean_whitespace(text: str) -> str:
    """Normalize line endings and collapse excessive blank lines."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    cleaned = "\n".join(lines).strip()
    while "\n\n\n" in cleaned:
        cleaned = cleaned.replace("\n\n\n", "\n\n")
    return cleaned


def extract_metadata(record: SecurityRecord) -> SecurityRecord:
    """Extract function name, dangerous calls, and other metadata from code.

    Uses lightweight regex extraction. The full Tree-sitter parser is available
    at core.parser but would be too heavy for bulk preprocessing of 20k+ records.
    This stage focuses on metadata that improves retrieval filtering.
    """
    code = record.vulnerable_code

    # Extract function name (C/C++/Java style)
    if not record.function_name:
        fn_match = re.search(
            r"(?:void|int|char|float|double|long|unsigned|static|public|private|protected)\s+"
            r"(\w+)\s*\(",
            code,
        )
        if fn_match:
            record.function_name = fn_match.group(1)

    # Extract dangerous API calls present in the code
    if not record.dangerous_calls:
        found_calls: list[str] = []
        for call in _DANGEROUS_CALLS:
            # Match the call name followed by '(' to avoid false positives
            if re.search(rf"\b{re.escape(call)}\s*\(", code):
                found_calls.append(call)
        record.dangerous_calls = sorted(set(found_calls))

    return record


def normalize_record(record: SecurityRecord) -> SecurityRecord:
    """Apply all normalization steps to a single record."""
    record.language = normalize_language(record.language)
    record.cwe = normalize_cwe(record.cwe)
    record.severity = normalize_severity(record.severity)
    record.vulnerable_code = clean_whitespace(record.vulnerable_code)
    if record.patched_code:
        record.patched_code = clean_whitespace(record.patched_code)
    if record.description:
        record.description = record.description.strip()
    return record


def validate_record(record: SecurityRecord) -> bool:
    """Return True if the record contains all required fields for ingestion."""
    if not record.vulnerable_code or len(record.vulnerable_code.strip()) < 15:
        return False
    if not record.cwe or record.cwe == "Unknown":
        # Allow unknown CWE but require non-empty code
        pass
    if not record.dataset:
        return False
    return True


def preprocess_batch(
    batch: list[SecurityRecord],
    stats: IngestionStats,
    seen_hashes: set[str],
) -> list[SecurityRecord]:
    """Process a batch of records: normalize, extract metadata, validate, deduplicate."""
    valid_records: list[SecurityRecord] = []
    
    for record in batch:
        stats.loaded += 1
        record = normalize_record(record)
        record = extract_metadata(record)
        
        if validate_record(record):
            if record.content_hash in seen_hashes:
                stats.duplicates += 1
            else:
                seen_hashes.add(record.content_hash)
                valid_records.append(record)
                stats.valid += 1
        else:
            stats.invalid += 1
            
    return valid_records


def compute_dataset_statistics(
    records: list[SecurityRecord],
) -> dict[str, Any]:
    """Compute distribution statistics useful for dissertation figures."""
    lang_dist: Counter[str] = Counter()
    cwe_dist: Counter[str] = Counter()
    sev_dist: Counter[str] = Counter()
    dataset_lang: dict[str, Counter[str]] = {}

    for r in records:
        lang_dist[r.language] += 1
        cwe_dist[r.cwe] += 1
        sev_dist[r.severity] += 1
        if r.dataset not in dataset_lang:
            dataset_lang[r.dataset] = Counter()
        dataset_lang[r.dataset][r.language] += 1

    return {
        "language_distribution": dict(lang_dist.most_common()),
        "top_10_cwe": dict(cwe_dist.most_common(10)),
        "severity_distribution": dict(sev_dist.most_common()),
        "per_dataset_language": {
            ds: dict(counts.most_common()) for ds, counts in dataset_lang.items()
        },
    }
