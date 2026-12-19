"""Proof-producing analysis of named extended IPv4 policy snapshots."""

from .diagnostics import Diagnostic
from .parser import describe

__all__ = ["Diagnostic", "describe"]
