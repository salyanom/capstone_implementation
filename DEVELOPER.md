# Secure Code Forensics IDE - Developer Guide

Welcome to the internal developer guide for the Secure Code Forensics IDE. This document covers the architecture, component layout, and the process of extending the platform.

## Runtime Architecture

The system executes in a linear pipeline orchestration sequence entirely managed by `SecurityPipeline`.

```mermaid
flowchart TD
    UI[Desktop UI] --> |run_scan| Pipeline(SecurityPipeline)
    CLI[CLI] --> |run_scan| Pipeline
    
    subgraph Core Orchestration
        Pipeline --> Scanner(RepositoryScanner)
        Scanner --> Parser(TreeSitterParser)
        Parser --> AST(ASTAnalyzer)
        AST --> LLM(LLM Inference Client)
        LLM --> RAG(RAG Engine)
        RAG --> Categorization(Categorization Agent)
        Categorization --> Validation(Validation Agent)
        Validation --> Explainability(Explainability Agent)
        Explainability --> Refactoring(Advisory Refactoring Agent)
        Refactoring --> Persistence(Persistence Layer)
    end
```

## Directory Layout

```text
core/
├── config/             # System configuration
├── datasets/           # Preprocessing and normalization
├── forensics/          # AI Reasoning layers
│   └── agents/         # Domain-specific AI Agents (Categorization, Validation, Explainability, Patching)
├── knowledge/          # FAISS/Qdrant Vector DB embeddings and RAG logic
├── llm/                # Universal LLM Client & Prompt Management
├── orchestration/      # Central SecurityPipeline logic
├── parser/             # Native Tree-sitter AST extraction
├── persistence/        # SQLite Database connection and domain queries
└── scanner/            # File system traversal and language detection

modules/                # Legacy Compatibility Wrappers (Keep until v1.0)
database/               # Local SQLite database files
data/                   # Vector metadata and JSONL raw data
knowledge/              # Persistent knowledge base
ui_desktop.py           # Tkinter Graphical Interface
main.py                 # Thin CLI Wrapper
```

## Agent Responsibilities

The domain-specific AI logic is divided into explicit agents inside `core/forensics/agents/`:

- **Categorization Agent**: Receives a raw vulnerability snippet and determines the CWE, severity, and basic category.
- **Validation Agent**: Takes categorized findings and cross-references them with RAG context to confirm or reject false positives.
- **Explainability Agent**: Generates a human-readable, educational explanation of the vulnerability mechanics.
- **Advisory Refactoring Agent**: Generates a secure code patch that remediates the vulnerability.

## Component Responsibilities

- **Scanner**: (`core/scanner/`) Crawls the target directory, respects `.gitignore`, and detects the language of each file.
- **Parser**: (`core/parser/`) Loads the appropriate `tree-sitter-*` grammar and converts the source code into a syntactic AST.
- **Knowledge**: (`core/knowledge/`) Manages local vector databases, offline knowledge bases, and dataset preprocessing.
- **RAG Engine**: (`core/rag/`) Performs cosine similarity searches to retrieve relevant threat intel for AST findings.
- **LLM**: (`core/llm/`) Abstract client that interfaces with local (Ollama) or remote (OpenAI) models, managing inference retries and system prompts.
- **Persistence**: (`core/persistence/`) Manages state storage (scans, vulnerabilities, chat history) using a thread-safe SQLite connection pool.
- **SecurityPipeline**: (`core/orchestration/`) Orchestrates the sequential execution of all above components into a single `run_scan()` API.

## Migration History

- **Phase 0**: Monolithic implementation utilizing `agents/` and `services/`.
- **Phase 1**: Migrated Knowledge Base and RAG embeddings to isolated `core/knowledge/` and `core/datasets/`.
- **Phase 2**: Replaced heuristic regex parsing with genuine `tree-sitter` native grammars (`core/parser/`).
- **Phase 3**: Extracted LLM, Prompts, and explicit AI Agents into `core/forensics/`.
- **Phase 4**: Decoupled UI, persistence, and entry points, deleting the deprecated `agents/` and `services/` architecture.

## Extension Guide

### Adding a new LLM Provider
1. Create `core/llm/providers/new_provider.py`.
2. Implement an `infer()` method matching the signature in `core.llm.client`.
3. Add the provider selection logic in `core/llm/client.py` inside `execute_inference()`.

### Adding a new Programming Language
1. Ensure the required `tree-sitter-<language>` pip package is installed.
2. Register the language in `core/scanner/language_detector.py`.
3. Add the grammar to `core/parser/tree_sitter_parser.py` inside `_load_language()`.

### Adding a new Agent
1. Create `core/forensics/agents/new_agent.py`.
2. Implement the agent class and its prompts.
3. Integrate the agent into `core/orchestration/pipeline.py` within the `run_scan()` method.
