"""
PacketWatch - Detector Package

Each detector module implements a BaseDetector subclass.
Detectors are auto-discovered via the registry.
"""

from abc import ABC, abstractmethod
from typing import Any

from ..models import Packet, Flow, Anomaly


class BaseDetector(ABC):
    """Base class for all PacketWatch detectors."""

    name: str = ""
    description: str = ""
    mitre_technique: str = ""
    severity: str = "LOW"

    @abstractmethod
    def detect(self, flows: list[Flow], packets: list[Packet]) -> list[Anomaly]:
        """Analyze flows and packets for suspicious activity.

        Args:
            flows: Reconstructed network flows.
            packets: Raw parsed packets (for packet-level analysis).

        Returns:
            List of Anomaly objects detected.
        """
        ...


# Detector registry (populated by _auto_discover)
_registry: dict[str, type[BaseDetector]] = {}


def register(detector_class: type[BaseDetector]) -> type[BaseDetector]:
    """Register a detector class."""
    name = getattr(detector_class, "name", detector_class.__name__)
    _registry[name] = detector_class
    return detector_class


def get_detector(name: str) -> BaseDetector:
    """Get a detector instance by name."""
    if name not in _registry:
        raise KeyError(f"Unknown detector: {name}. Available: {list(_registry.keys())}")
    return _registry[name]()


def list_detectors() -> dict[str, dict[str, str]]:
    """List all registered detectors with metadata."""
    return {
        name: {
            "name": name,
            "description": cls.description,
            "mitre_technique": cls.mitre_technique,
            "severity": cls.severity,
        }
        for name, cls in _registry.items()
    }


def _auto_discover() -> None:
    """Auto-discover and register all detector modules."""
    import importlib
    import pkgutil

    package_path = __path__[0]  # type: ignore
    for finder, module_name, is_pkg in pkgutil.iter_modules([package_path]):
        if module_name == "__init__":
            continue
        try:
            importlib.import_module(f".{module_name}", __package__)
        except ImportError as e:
            import warnings
            warnings.warn(f"Failed to load detector {module_name}: {e}")


# Auto-discover detectors on import
_auto_discover()
