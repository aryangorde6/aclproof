"""Independent proof checker for aclproof.

It parses the original inputs with its own code and re-verifies every claim of
a proof against them. It never imports the engine that produced the proof.
"""

from .api import describe, verify
from .diagnostics import Diagnostic
from .verifier import Verified

__all__ = ["Diagnostic", "Verified", "describe", "verify"]
