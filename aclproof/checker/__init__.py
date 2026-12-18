"""Independent proof checker for aclproof.

It parses the original inputs with its own code and re-verifies every claim of
a proof against them. It never imports the engine that produced the proof.
"""

from .api import describe
from .diagnostics import Diagnostic

__all__ = ["Diagnostic", "describe"]
