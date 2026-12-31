"""Features of this fork, kept out of upstream files. FORK.md lists what gets replaced."""

from types import ModuleType

from ..core import recorder
from .traffic_db import TrafficDB


def replace_attribute(module: ModuleType, name: str, value: object) -> None:
    """Swap an upstream name; raise when upstream no longer has it."""
    getattr(module, name)
    setattr(module, name, value)


# core.server creates a database when it is imported, so this cannot wait for fork.server.
replace_attribute(recorder, "TrafficDB", TrafficDB)
