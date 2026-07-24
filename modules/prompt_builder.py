from __future__ import annotations

from typing import Any

from core.llm.prompts import explanation, verification


class PromptBuilderModule:
    """Legacy wrapper for Prompt Builder."""

    def __init__(self, max_input_tokens: int = 3500):
        self.max_input_tokens = max_input_tokens

    def build_verification_prompt(
        self,
        ast_candidate: dict[str, Any],
        rag_context: dict[str, Any],
        lang_id: str,
        custom_system_prompt: str | None = None,
    ) -> dict[str, Any]:
        return verification.build_verification_prompt(
            ast_candidate,
            rag_context,
            lang_id,
            self.max_input_tokens,
            custom_system_prompt,
        )

    def build_chat_prompt(
        self,
        question: str,
        active_code: str,
        lang_id: str,
        rag_context: dict[str, Any],
        history: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        return explanation.build_chat_prompt(
            question, active_code, lang_id, rag_context, history
        )
