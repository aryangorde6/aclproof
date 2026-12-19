"""Canonical §4.4 records. Keep all bytes private until the final deadline check."""

import hashlib
import json

from . import budget as limits
from .budget import Budget
from .comparison import compare
from .diagnostics import check_time, deadline_for, expire, public_call
from .parser import Request, parse
from .point import decide


class Proof:
    def __init__(self, budget: Budget):
        self.budget = budget
        self._data = bytearray()

    def emit(self, *fields: object) -> None:
        record = json.dumps(fields, separators=(",", ":")).encode("ascii") + b"\n"
        check_time(self.budget.deadline)
        if len(self._data) + len(record) > limits.MAX_BYTES:
            expire("proof_bytes")
        if fields[0] == "split":
            self.budget.grow(1)
        self._data.extend(record)

    def finish(self, request: Request, verdict: str, already: bool | None,
               witnesses: tuple[tuple, ...]) -> bytes:
        warnings = request.first.warnings
        if request.second is not None:
            warnings += request.second.warnings + request.ticket_warnings
        for code, role, line, column, field, low, high in warnings:
            self.emit("warning", role, line, column, code, field, low, high)
        for witness in witnesses:
            self.emit("witness", *witness)
        self.emit("summary", verdict, already, self.budget.leaves, len(warnings), len(witnesses))
        self.emit("end")
        body = bytes(self._data)
        check_time(self.budget.deadline)
        return body


@public_call
def run(operation: str, inputs: dict[str, bytes], *, deadline: float | None = None) -> bytes:
    """Produce a certificate bound to the original role-labelled input bytes."""
    end = deadline_for(deadline)
    request = parse(operation, inputs, end)
    budget = Budget(end)
    proof = Proof(budget)
    proof.emit("header", 1, 2, operation, request.first.name, "ipv4-unfragmented-v1")
    for role, raw in inputs.items():
        proof.emit("input", role, len(raw), hashlib.sha256(raw).hexdigest())

    if request.point is None:
        return proof.finish(request, *compare(request, budget, proof.emit))
    winner = decide(request.first.rules, request.point, budget)
    proof.emit("point", *request.point, *winner)
    return proof.finish(request, winner[2].upper(), None, ())
