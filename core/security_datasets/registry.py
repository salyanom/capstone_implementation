"""Dataset loader registry — discovers and runs all registered loader adapters."""

from __future__ import annotations

import os
from typing import Any, Iterable

from core.security_datasets.loaders.base import BaseDatasetLoader
from core.security_datasets.loaders.bigvul import BigVulLoader
from core.security_datasets.loaders.devign import DevignLoader
from core.security_datasets.loaders.juliet import JulietLoader
from core.security_datasets.loaders.primevul import PrimeVulLoader
from core.security_datasets.models import SecurityRecord


class DatasetLoaderRegistry:
    """Discovers and executes all dataset loader adapters.

    New datasets can be added by registering a new loader instance
    without modifying the pipeline or any other module.
    """

    def __init__(self, root_dir: str):
        self._root_dir = root_dir
        self._loaders: list[BaseDatasetLoader] = []
        self._register_defaults()

    def _register_defaults(self) -> None:
        knowledge_dir = os.path.join(self._root_dir, "knowledge")
        data_dir = os.path.join(self._root_dir, "data")

        self._loaders = [
            JulietLoader(knowledge_dir),
            PrimeVulLoader(data_dir),
            BigVulLoader(data_dir),
            DevignLoader(data_dir),
        ]

    def register(self, loader: BaseDatasetLoader) -> None:
        """Register an additional dataset loader at runtime."""
        self._loaders.append(loader)

    def iter_all(self) -> dict[str, Iterable[SecurityRecord]]:
        """Return iterables for all registered loaders."""
        results: dict[str, Iterable[SecurityRecord]] = {}
        for loader in self._loaders:
            results[loader.dataset_name] = loader.load_stream()
        return results

    @property
    def loader_names(self) -> list[str]:
        return [loader.dataset_name for loader in self._loaders]
