"""Superfluid Defence detector worker SDK."""

from .detector import Descriptor, Detector, StateNeeds
from .state import ScopeError, State
from .types import (
    CLASSIFICATIONS,
    LATE,
    ON_TIME,
    SEVERITIES,
    Batch,
    Context,
    DataGap,
    EntityRef,
    Event,
    EvidenceDraft,
    ObservationDraft,
    PayloadRef,
    canonical_json,
    join_classification,
)

__all__ = [
    "Batch",
    "CLASSIFICATIONS",
    "Context",
    "DataGap",
    "Descriptor",
    "Detector",
    "EntityRef",
    "Event",
    "EvidenceDraft",
    "LATE",
    "ON_TIME",
    "ObservationDraft",
    "PayloadRef",
    "SEVERITIES",
    "ScopeError",
    "State",
    "StateNeeds",
    "canonical_json",
    "join_classification",
]
