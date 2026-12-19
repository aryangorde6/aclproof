"""Re-establish every claim of a proof from the original inputs (§4.5)."""

import hashlib
from dataclasses import dataclass

from .budget import Budget
from .decision import SourceWarning
from .diagnostics import rejected
from .index import RuleIndex
from .regions import (
    ROOTS,
    Region,
    RootClass,
    Winner,
    contains,
    intersects,
    matches_packet,
    packet_winner,
    split_region,
    whole_region,
)
from .sources import Acl, Packet, Sources
from .wire import ProofReader, Record

FORMAT_VERSION = 1
SEMANTICS_VERSION = 2
DOMAIN = "ipv4-unfragmented-v1"

# §4.5 item 5: the order witnesses and verdict parts appear in.
CATEGORIES = {"diff": ("OPENED", "CLOSED"), "check": ("MISSING", "UNEXPECTED")}

# Root index, source, destination, port: the order that picks a witness.
Corner = tuple[int, int, int, int]


@dataclass(frozen=True)
class Verified:
    """The answer, rebuilt from the inputs and matched against the proof."""

    operation: str
    verdict: str
    exit_status: int
    already_satisfied: bool | None
    point: tuple | None
    witnesses: tuple[tuple, ...]
    warnings: tuple[tuple[str, str, int, int, str], ...]
    leaf_count: int


def verify_proof(
    operation: str,
    inputs: dict[str, bytes],
    sources: Sources,
    proof: bytes,
    budget: Budget,
) -> Verified:
    """Consume the whole proof in stream order and return the verified answer."""
    budget.check_proof_size(proof)
    reader = ProofReader(proof, budget)
    _check_header(reader, operation, sources.acls[0].name)
    _check_inputs(reader, inputs)

    point = None
    witnesses: tuple[tuple, ...] = ()
    already_satisfied = None
    if sources.packet is not None:
        point = _check_point(reader, sources.acls[0], sources.packet, budget)
        verdict = point[-1].upper()
        exit_status = 0
    else:
        trees = _TreeVerifier(operation, sources, reader, budget)
        trees.run()
        witnesses = trees.expected_witnesses()
        already_satisfied = trees.already_satisfied
        present = [witness[0] for witness in witnesses]
        clean = "UNCHANGED" if operation == "diff" else "EXACT"
        changed = "CHANGED" if operation == "diff" else "+".join(present)
        verdict = changed if present else clean
        exit_status = 1 if present else 0

    warnings = _source_warnings(sources)
    summary = (
        verdict, already_satisfied, budget.leaves, len(warnings), len(witnesses),
    )  # fmt: skip
    _check_findings(reader, warnings, witnesses, summary)
    answer = Verified(
        operation=operation,
        verdict=verdict,
        exit_status=exit_status,
        already_satisfied=already_satisfied,
        point=point,
        witnesses=witnesses,
        warnings=tuple(_printable(warning) for warning in warnings),
        leaf_count=budget.leaves,
    )
    # Last, because formatting thousands of warnings takes time as well.
    budget.check_time()
    return answer


def _require(record: Record, expected: tuple, reason: str) -> None:
    if record.fields != expected:
        raise rejected(record.line, reason)


def _check_header(reader: ProofReader, operation: str, name: str) -> None:
    expected = (FORMAT_VERSION, SEMANTICS_VERSION, operation, name, DOMAIN)
    _require(reader.expect("header"), expected, "binding")


def _check_inputs(reader: ProofReader, inputs: dict[str, bytes]) -> None:
    for role, data in inputs.items():
        digest = hashlib.sha256(data).hexdigest()
        _require(reader.expect("input"), (role, len(data), digest), "binding")


def _check_point(
    reader: ProofReader, acl: Acl, packet: Packet, budget: Budget
) -> tuple:
    """A wrong header is binding, a wrong result for it is winner (§4.5)."""
    record = reader.expect("point")
    if record.fields[:4] != tuple(packet):
        raise rejected(record.line, "binding")
    winner = packet_winner(
        acl.decisions, packet, lambda: budget.compare(record.line)
    )
    if record.fields[4:] != tuple(winner):
        raise rejected(record.line, "winner")
    return (*packet, *winner)


class _TreeVerifier:
    """Checks the four region trees and collects what their leaves imply."""

    def __init__(
        self, operation: str, sources: Sources, reader: ProofReader, budget: Budget
    ) -> None:
        self.operation = operation
        self.old, self.new = sources.acls
        self.old_index = RuleIndex(self.old.decisions)
        self.new_index = RuleIndex(self.new.decisions)
        self.ticket = sources.ticket
        self.reader = reader
        self.budget = budget
        # Null on diff. On check, true until a leaf inside the ticket disagrees.
        self.already_satisfied = None if sources.ticket is None else True
        self._least_corner: dict[str, Corner] = {}
        self._last_line = 0

    def run(self) -> None:
        """Walk each root with a stack of boxes that no leaf has closed yet."""
        for index, root in enumerate(ROOTS):
            marker = self.reader.expect("root")
            _require(marker, (root.name,), "coverage")
            if index == 0:
                self.budget.open_leaves(len(ROOTS), marker.line)
            pending = [whole_region(root)]
            while pending:
                region = pending.pop()
                record = self.reader.read()
                if record.kind == "split":
                    halves = split_region(region, *record.fields)
                    if halves is None:
                        raise rejected(record.line, "coverage")
                    self.budget.open_leaves(1, record.line)
                    low, high = halves
                    pending += (high, low)  # the low subtree comes first
                elif record.kind == "leaf":
                    self._check_leaf(record, index, root, region)
                else:
                    raise rejected(record.line, "coverage")
                self._last_line = record.line

    def _check_leaf(
        self, record: Record, index: int, root: RootClass, region: Region
    ) -> None:
        def count() -> None:
            self.budget.compare(record.line)

        old = self.old_index.winner(root, region, count)
        if old is None or record.fields[:3] != tuple(old):
            raise rejected(record.line, "winner")
        new = self.new_index.winner(root, region, count)
        if new is None or record.fields[3:6] != tuple(new):
            raise rejected(record.line, "winner")

        inside = self._membership(root, region, count)
        if inside == "partial" or record.fields[6] is not inside:
            raise rejected(record.line, "membership")
        if inside and old.action != self.ticket.decision.action:
            self.already_satisfied = False

        category, _ = self._judge(old, new, inside)
        if category is not None:
            # Leaves come in the order of the cuts. After a cut on the port, a
            # later leaf can hold a lower source, so every leaf is compared.
            corner = (index, region.src_lo, region.dst_lo, region.port_lo or 0)
            least = self._least_corner.get(category, corner)
            self._least_corner[category] = min(least, corner)

    def _membership(self, root: RootClass, region: Region, count) -> bool | str | None:
        """Null on diff. A leaf the ticket covers only in part is refused."""
        if self.ticket is None:
            return None
        count()
        if not intersects(self.ticket.decision, root, region):
            return False
        return True if contains(self.ticket.decision, root, region) else "partial"

    def _judge(
        self, old: Winner, new: Winner, inside: bool | None
    ) -> tuple[str | None, str]:
        """Return the finding, if any, and the expected action (§4.5 item 4)."""
        expected = self.ticket.decision.action if inside else old.action
        if new.action == expected:
            return None, expected
        if self.operation == "diff":
            return ("OPENED" if new.action == "permit" else "CLOSED"), expected
        return ("MISSING" if inside else "UNEXPECTED"), expected

    def expected_witnesses(self) -> tuple[tuple, ...]:
        """Replay the least offending header of each category on its own."""
        witnesses = []
        for category in CATEGORIES[self.operation]:
            if category not in self._least_corner:
                continue
            index, src, dst, port = self._least_corner[category]
            root = ROOTS[index]
            packet = Packet(root.protocol, src, dst, port if root.has_ports else None)

            def count() -> None:
                self.budget.compare(self._last_line)

            old = packet_winner(self.old.decisions, packet, count)
            new = packet_winner(self.new.decisions, packet, count)
            replayed, expected = self._judge(old, new, self._asks_for(packet, count))
            if replayed != category:
                # Leaf and point evaluation disagree: a defect here, not in the proof.
                raise RuntimeError("replay contradicts a verified leaf")
            witnesses.append((category, *packet, *old, expected, *new))
        return tuple(witnesses)

    def _asks_for(self, packet: Packet, count) -> bool | None:
        if self.ticket is None:
            return None
        count()
        return matches_packet(self.ticket.decision, packet)


def _source_warnings(sources: Sources) -> tuple[SourceWarning, ...]:
    """All warnings in role, line and column order (§4.3)."""
    warnings = [warning for acl in sources.acls for warning in acl.warnings]
    if sources.ticket is not None:
        warnings.extend(sources.ticket.warnings)
    return tuple(warnings)


def _check_findings(
    reader: ProofReader,
    warnings: tuple[SourceWarning, ...],
    witnesses: tuple[tuple, ...],
    summary: tuple,
) -> None:
    """Match the closing records: warnings, witnesses, summary, end.

    Reading a later section while a record is due means that record is missing.
    One more of the same kind means a surplus record. Both are named after the
    section. Any other kind is out of order, which is coverage.
    """
    record = reader.read()
    for warning in warnings:
        if record.kind in ("witness", "summary"):
            raise rejected(record.line, "warning")
        _require_kind(record, "warning")
        expected = (
            warning.role, warning.line, warning.column, warning.code,
            warning.field, warning.low, warning.high,
        )  # fmt: skip
        _require(record, expected, "warning")
        record = reader.read()
    if record.kind == "warning":
        raise rejected(record.line, "warning")

    for witness in witnesses:
        if record.kind == "summary":
            raise rejected(record.line, "witness")
        _require_kind(record, "witness")
        _require(record, witness, "witness")
        record = reader.read()
    if record.kind == "witness":
        raise rejected(record.line, "witness")

    _require_kind(record, "summary")
    _require(record, summary, "summary")
    record = reader.read()
    if record.kind == "summary":
        raise rejected(record.line, "summary")
    _require_kind(record, "end")
    reader.expect_end_of_proof()


def _require_kind(record: Record, kind: str) -> None:
    if record.kind != kind:
        raise rejected(record.line, "coverage")


def _printable(warning: SourceWarning) -> tuple[str, str, int, int, str]:
    """The §4.3 form of a warning, with addresses in dotted decimal."""
    if warning.code == "MASKED_ADDRESS":
        low, high = _dotted(warning.low), _dotted(warning.high)
        detail = f"{warning.field} matches {low} through {high}"
    else:
        detail = f"{warning.field} excluded from decision"
    return (warning.code, warning.role, warning.line, warning.column, detail)


def _dotted(address: int) -> str:
    return ".".join(str(address >> shift & 255) for shift in (24, 16, 8, 0))
