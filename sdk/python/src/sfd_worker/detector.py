"""The detector authoring API."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .state import State
from .types import Batch, Context, ObservationDraft


@dataclass(frozen=True)
class StateNeeds:
    """Key prefixes the detector reads and writes."""

    prefixes: tuple[str, ...] = ()
    max_keys: int = 0
    max_bytes: int = 0


@dataclass(frozen=True)
class Descriptor:
    id: str
    version: str
    required_kinds: tuple[str, ...]
    signals: tuple[str, ...]
    optional_kinds: tuple[str, ...] = ()
    state: StateNeeds = field(default_factory=StateNeeds)
    needs_payload: bool = False
    plugin_id: str = ""
    plugin_version: str = ""


class Detector:
    """Subclass this."""

    def __init__(self, config: Mapping[str, Any]):
        self.config = dict(config)

    def describe(self) -> Descriptor:
        raise NotImplementedError

    def detect(self, batch: Batch, state: State, ctx: Context) -> Sequence[ObservationDraft]:
        raise NotImplementedError
