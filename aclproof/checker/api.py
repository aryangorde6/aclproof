"""The public functions: validate the request, then describe or verify it."""

from collections.abc import Callable
from functools import wraps
from typing import TypeVar

from .budget import Budget
from .diagnostics import Diagnostic, internal_error, usage_error
from .sources import Acl, Packet, Ticket, parse_sources
from .verifier import Verified, verify_proof

_Result = TypeVar("_Result")


def _guarded(function: Callable[..., _Result]) -> Callable[..., _Result]:
    """Turn a defect in this package into INTERNAL_ERROR, never an answer."""

    @wraps(function)
    def call(*args, **kwargs):
        try:
            return function(*args, **kwargs)
        except Diagnostic:
            raise
        except Exception as fault:
            raise internal_error() from fault

    return call


@_guarded
def describe(
    operation: str, inputs: dict[str, bytes], *, deadline: float | None = None
) -> tuple:
    """Return this parser's reading of every input as plain tuples (§4.2 item 6)."""
    budget = Budget(deadline)
    sources = parse_sources(operation, inputs, budget)
    described = [_describe_acl(acl) for acl in sources.acls]
    if sources.ticket is not None:
        described.append(_describe_ticket(sources.ticket))
    if sources.packet is not None:
        described.append(_describe_packet(sources.packet))
    budget.check_time()
    return tuple(described)


@_guarded
def verify(
    operation: str,
    inputs: dict[str, bytes],
    proof: bytes,
    *,
    deadline: float | None = None,
) -> Verified:
    """Parse the inputs, then accept the proof only if every claim holds (§4.5)."""
    budget = Budget(deadline)
    if not isinstance(proof, bytes):
        raise usage_error()
    sources = parse_sources(operation, inputs, budget)
    return verify_proof(operation, inputs, sources, proof, budget)


def _describe_acl(acl: Acl) -> tuple:
    decisions = tuple(tuple(decision) for decision in acl.decisions)
    warnings = tuple(tuple(warning) for warning in acl.warnings)
    return ("acl", acl.role, acl.name, decisions, warnings)


def _describe_ticket(ticket: Ticket) -> tuple:
    decision = ticket.decision
    warnings = tuple(tuple(warning) for warning in ticket.warnings)
    location = (decision.line, decision.column)
    return ("ticket", "ticket", *location, *decision.key, warnings)


def _describe_packet(packet: Packet) -> tuple:
    return ("packet", "packet", *packet)
