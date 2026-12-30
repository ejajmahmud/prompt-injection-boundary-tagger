"""HMAC-keyed randomized XML boundary tagger and output spoof detector."""
from .core import (
    BoundaryFinding,
    BoundaryTaggerError,
    OutputVerificationReport,
    TaggedBoundary,
    inspect_agent_output,
    verify_boundary_integrity,
    wrap_untrusted_chunk,
)

__version__ = "0.1.0"
__all__ = [
    "BoundaryFinding",
    "BoundaryTaggerError",
    "OutputVerificationReport",
    "TaggedBoundary",
    "inspect_agent_output",
    "verify_boundary_integrity",
    "wrap_untrusted_chunk",
]
