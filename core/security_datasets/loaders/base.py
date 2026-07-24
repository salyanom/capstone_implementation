"""Abstract base class for all dataset loader adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterable

from core.security_datasets.models import SecurityRecord


class BaseDatasetLoader(ABC):
    """Every dataset adapter must implement this interface.

    Subclasses convert a dataset's native format into a list of SecurityRecord
    objects, keeping the rest of the pipeline format-agnostic.
    """

    @property
    @abstractmethod
    def dataset_name(self) -> str:
        """Human-readable name of the dataset (e.g. 'Juliet', 'PrimeVul')."""

    @property
    def dataset_version(self) -> str:
        """Override to specify version metadata for reproducibility."""
        return "1.0"

    @abstractmethod
    def load_stream(self) -> Iterable[SecurityRecord]:
        """Yield security records one by one to avoid loading the entire dataset into RAM.

        Yields:
            SecurityRecord: A single parsed record ready for preprocessing.
        """
        pass
