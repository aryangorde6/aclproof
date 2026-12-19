"""Proof-producing analysis of named extended IPv4 policy snapshots."""

from .diagnostics import Diagnostic
from .parser import describe
from .proof import run

__all__ = ["Diagnostic", "describe", "run"]
