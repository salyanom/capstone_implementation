# Dissertation Implementation Review

This document highlights the discrepancies between the original theoretical architecture proposed in the dissertation (Chapters 3 and 4) and the final runtime implementation as of Phase 4.

> **Note:** The implementation represents the most stable, secure, and performant version of the system. The dissertation text should be updated to reflect these improvements, rather than attempting to force the code backward.

## 1. RAG Component Positioning
- **Dissertation**: RAG is often discussed as an initial retrieval step or sometimes intertwined with the parsing logic.
- **Implementation**: RAG has been explicitly isolated as a downstream consumer of the AST analyzer output. It sits precisely between the Tree-sitter AST extraction and the LLM Categorization Agent. 
- **Recommendation for text**: Clarify that RAG uses cosine similarity (`core/rag/engine.py`) purely on the extracted code candidates *before* the first LLM verification prompt is built.

## 2. Legacy Module Wrappers
- **Dissertation**: Does not mention "wrappers".
- **Implementation**: The `modules/` directory still exists containing compatibility wrappers (`modules/persistence.py`, `modules/ui_desktop.py`, etc.). These are necessary to prevent UI churn but do not contain business logic.
- **Recommendation for text**: Simply omit mention of the `modules/` wrappers in the dissertation architectural diagrams, and focus exclusively on the `core/` orchestration structure which reflects the pure theoretical design.

## 3. Explicit vs Implicit Agents
- **Dissertation**: Might refer to LLM interaction as a generic "Security Assistant" or a monolithic agent.
- **Implementation**: The system uses a highly robust, multi-agent linear pipeline (Categorization, Validation, Explainability, Advisory Refactoring).
- **Recommendation for text**: Ensure Chapter 4 details these four exact agents and the specific prompt responsibilities assigned to each in `core/forensics/agents/`.

## 4. UI Layer Instantiation
- **Dissertation**: May imply the UI coordinates the agents.
- **Implementation**: The `ui_desktop.py` and `main.py` entry points do nothing but call `SecurityPipeline.run_scan()`. The UI is completely decoupled from agent state, LLM inference, and RAG search.
- **Recommendation for text**: Emphasize this strong decoupling. The `SecurityPipeline` acts as the definitive Facade.

## 5. Parser Mechanism
- **Dissertation**: References heuristic parsers, Regex fallbacks, or `tree_sitter_languages`.
- **Implementation**: The system strictly uses official `tree-sitter-*` language packages (e.g., `tree-sitter-c`, `tree-sitter-cpp`). Heuristic parsing has been completely eliminated to ensure deterministic AST fidelity.
- **Recommendation for text**: Remove any remaining references to Regex extraction or heuristic parsing in the implementation chapters.
