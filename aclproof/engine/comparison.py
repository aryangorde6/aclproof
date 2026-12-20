"""Generate complete trees, then replay the least counterexamples (§4.5)."""

from collections.abc import Callable
from dataclasses import dataclass

from .budget import Budget
from .diagnostics import Diagnostic, check_time
from .grammar import Packet, Rule
from .parser import Request
from .point import Winner, decide, matches
from .regions import AXES, ROOTS, Box, Index, Split, domain


@dataclass(frozen=True)
class Finding:
    root: int
    point: Packet
    old: Winner
    new: Winner
    expected: str

    def key(self) -> tuple:
        return self.root, self.point.src, self.point.dst, self.point.port


class Findings:
    def __init__(self, ticket: Rule | None):
        self.ticket = ticket
        self.already = None if ticket is None else True
        self.least: dict[str, Finding] = {}

    def observe(self, root: int, box: Box, old: Winner, new: Winner, inside: bool | None) -> None:
        expected = old[2]
        if inside:
            expected = self.ticket.action
            if old[2] != expected:
                self.already = False
        if expected == new[2]:
            return

        if self.ticket is None:
            category = "OPENED" if new[2] == "permit" else "CLOSED"
        else:
            category = "MISSING" if inside else "UNEXPECTED"

        # Preorder is not packet order. The minimum of a uniform leaf is
        # its lower corner, even if we split on destination or port first.
        point = Packet(ROOTS[root][1], box[0][0], box[1][0],
                       box[2][0] if len(box) == 3 else None)
        candidate = Finding(root, point, old, new, expected)
        if category not in self.least or candidate.key() < self.least[category].key():
            self.least[category] = candidate

    def verdict(self) -> str:
        if self.ticket is None:
            return "CHANGED" if self.least else "UNCHANGED"
        return "+".join(self.categories()) or "EXACT"

    def categories(self) -> tuple[str, ...]:
        order = ("OPENED", "CLOSED") if self.ticket is None else ("MISSING", "UNEXPECTED")
        return tuple(key for key in order if key in self.least)


def _replay(category: str, finding: Finding, request: Request, budget: Budget) -> tuple:
    """Independently scan original priority order before emitting a witness."""
    point = finding.point
    old = decide(request.first.rules, point, budget)
    new = decide(request.second.rules, point, budget)
    expected = old[2]
    if request.ticket is not None:
        budget.examine()
        inside = matches(request.ticket, point)
        if inside:
            expected = request.ticket.action
        actual = "MISSING" if inside else "UNEXPECTED"
    else:
        actual = "OPENED" if new[2] == "permit" else "CLOSED"
    if (old != finding.old or new != finding.new or expected != finding.expected
            or actual != category or expected == new[2]):
        raise Diagnostic("INTERNAL_ERROR", "request", 1, 1, "internal error, no answer", 3)
    return category, *point, *old, expected, *new


def compare(request: Request, budget: Budget,
            emit: Callable[..., None]) -> tuple[str, bool | None, tuple[tuple, ...]]:
    budget.grow(4)
    indexes = [Index(request.first.rules, budget), Index(request.second.rules, budget)]
    # Let the list varying on fewer axes split first. For example, servers
    # on one port can isolate it before source/port pairs split by source.
    new_first = indexes[1].varying_axes() < indexes[0].varying_axes()
    if new_first:
        indexes.reverse()
    if request.ticket is not None:
        indexes.append(Index((request.ticket,), budget))
    findings = Findings(request.ticket)
    for rank, (root, protocol) in enumerate(ROOTS):
        emit("root", root)
        pending = [domain(protocol)]
        while pending:
            check_time(budget.deadline)
            box = pending.pop()
            winners = []
            for index in indexes:
                result = index.resolve(root, box, budget)
                if isinstance(result, Split):
                    # Push high first to emit the entire low subtree first.
                    emit("split", AXES[result.axis], result.cut)
                    low, high = result.children(box)
                    pending.extend((high, low))
                    break
                winners.append(result)
            else:
                old, new = winners[:2]
                if new_first:
                    old, new = new, old
                # In the one-rule ticket index only implicit deny has line 0.
                inside = None if request.ticket is None else winners[2][0] != 0
                emit("leaf", *old, *new, inside)
                findings.observe(rank, box, old, new, inside)

    witnesses = tuple(_replay(key, findings.least[key], request, budget)
                      for key in findings.categories())
    return findings.verdict(), findings.already, witnesses
