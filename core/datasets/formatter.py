"""Task formatters for transforming security records into LLM fine-tuning formats."""

from __future__ import annotations

import json
from typing import Any

from core.security_datasets.models import SecurityRecord


class TaskFormatter:
    """Generates structured ChatML formatted examples from a record."""
    
    def _create_chat(self, prompt: str, completion: str) -> dict[str, Any]:
        """Wrap prompt and completion in a ChatML standard format."""
        return {
            "messages": [
                {"role": "user", "content": prompt},
                {"role": "assistant", "content": completion}
            ]
        }

    def format_detection(self, record: SecurityRecord) -> dict[str, Any] | None:
        """Format for vulnerability detection (Identify CWE and Description)."""
        if not record.cwe or record.cwe == "Unknown":
            return None
            
        prompt = (
            f"Analyze the following {record.language} code for security vulnerabilities. "
            f"If a vulnerability exists, identify its CWE category and provide a brief description.\n\n"
            f"```\n{record.vulnerable_code}\n```"
        )
        
        # We enforce a strict structured JSON response for the assistant
        completion = json.dumps({
            "vulnerability": True,
            "cwe": record.cwe,
            "description": record.description,
        }, ensure_ascii=False)
        
        return self._create_chat(prompt, completion)

    def format_patch(self, record: SecurityRecord) -> dict[str, Any] | None:
        """Format for patch generation."""
        if not record.patched_code:
            return None
            
        prompt = (
            f"The following {record.language} code contains a {record.cwe} vulnerability. "
            f"Generate a secure patched version of this code.\n\n"
            f"```\n{record.vulnerable_code}\n```"
        )
        
        completion = (
            f"Here is the secured version of the code:\n\n"
            f"```\n{record.patched_code}\n```"
        )
        
        return self._create_chat(prompt, completion)

    def format_binary(self, record: SecurityRecord) -> dict[str, Any] | None:
        """Format for basic binary vulnerability detection (Yes/No)."""
        prompt = (
            f"Inspect the following {record.language} code. "
            f"Is this code vulnerable to security exploits?\n\n"
            f"```\n{record.vulnerable_code}\n```"
        )
        
        completion = json.dumps({"vulnerable": True}, ensure_ascii=False)
        return self._create_chat(prompt, completion)

    def format_all_possible(self, record: SecurityRecord) -> list[dict[str, Any]]:
        """Return all valid formatted examples for this record."""
        examples = []
        
        detection = self.format_detection(record)
        if detection:
            examples.append(detection)
            
        patch = self.format_patch(record)
        if patch:
            examples.append(patch)
            
        if not detection and not patch:
            # Fallback to binary only if we can't do rich detection
            binary = self.format_binary(record)
            if binary:
                examples.append(binary)
                
        return examples
