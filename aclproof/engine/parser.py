"""Role ordering, complete snapshots and the public parser description."""

import re
from dataclasses import dataclass

from .diagnostics import Diagnostic, check_time, deadline_for, public_call
from .grammar import (
    ACTIONS, INVALID_PACKET, INVALID_TICKET, Packet, Rule, Warning, decimal,
    decision, packet,
)
from .source import Line, SHOW_DETAIL, Source

_ROLES = {"decide": ("acl", "packet"), "diff": ("old", "new"),
          "check": ("old", "new", "ticket")}
_HEADER = "expected ip access-list extended NAME"
_HEADINGS = (("Standard", "IP", "access", "list"), ("Extended", "IP", "access", "list"))


@dataclass(frozen=True)
class Policy:
    role: str
    name: str
    rules: tuple[Rule, ...]
    warnings: tuple[Warning, ...]

    def description(self) -> tuple:
        return ("acl", self.role, self.name, tuple(map(tuple, self.rules)), self.warnings)


@dataclass(frozen=True)
class Request:
    first: Policy
    second: Policy | None = None
    ticket: Rule | None = None
    ticket_warnings: tuple[Warning, ...] = ()
    point: Packet | None = None


def _header(line: Line, required_name: str | None) -> str:
    if line.word == "ipv6":
        line.fail("UNSUPPORTED_ACL", "unsupported ACL ipv6")
    if line.word == "access-list":
        line.fail("UNSUPPORTED_ACL", "unsupported ACL numbered")
    for token in ("ip", "access-list", "extended"):
        if token == "extended" and line.word == "standard":
            line.fail("UNSUPPORTED_ACL", "unsupported ACL standard")
        if line.word != token:
            line.fail("BAD_HEADER", _HEADER)
        line.take()
    name = line.word
    if name.isdigit():
        line.fail("UNSUPPORTED_ACL", "unsupported ACL numbered")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,29}", name):
        line.fail("BAD_HEADER", _HEADER)
    column = line.column
    line.take()
    line.reject_counter()
    if line.word:
        line.fail("BAD_HEADER", _HEADER)
    if required_name is not None and required_name != name:
        line.fail("NAME_MISMATCH", "ACL names differ", column)
    return name


def _sequence(line: Line) -> int | None:
    if line.word[0] not in "+-0123456789":
        return None
    seq = decimal(line.word, 2147483647)
    if not seq:
        line.fail("BAD_SEQUENCE", "expected sequence 1 to 2147483647")
    line.take()
    return seq


def _remark(line: Line) -> None:
    line.take()
    detail = "remark requires 1 to 100 bytes"
    if not line.word:
        line.fail("BAD_REMARK", detail)
    if len(line.text.rstrip()) - (line.column - 1) > 100:
        line.fail("BAD_REMARK", detail, line.column + 100)


def _policy(source: Source, required_name: str | None = None) -> Policy:
    rules: list[Rule] = []
    warnings: list[Warning] = []
    numbers: dict[int, tuple[int, int]] = {}
    keys: dict[tuple, Rule] = {}
    for line in source:
        if (line.word == "show" or line.word.endswith(("#", ">"))
                or line.words[:4] in _HEADINGS):
            line.fail("SHOW_OUTPUT", SHOW_DETAIL)
        if source.header is None:
            name = _header(line, required_name)
            source.header = line.number
            continue
        if line.words[:2] == ("ip", "access-list"):
            line.fail("MULTIPLE_ACLS", "one ACL per file")

        first = line.column
        seq = _sequence(line)
        if line.word == "remark":
            _remark(line)
            continue
        if line.word not in ACTIONS:
            line.fail("BAD_ACTION", "expected permit or deny")
        if rules and (rules[0].seq is None) != (seq is None):
            line.fail("MIXED_SEQUENCE", "mixed sequence numbering", first)

        rule = decision(line, seq, warnings)
        # §4.3 gives syntax priority over duplicates. §4.6 ruling 1 distinguishes
        # the sequence-token location from the action-token location.
        if seq is not None:
            if seq in numbers:
                row, col = numbers[seq]
                line.fail("DUPLICATE_SEQUENCE", f"sequence first used at {row}:{col}", first)
            numbers[seq] = (line.number, first)
        key = rule[3:]
        if key in keys:
            prior = keys[key]
            line.fail("DUPLICATE_ACE", f"decision first used at {prior.line}:{prior.column}",
                      rule.column)
        keys[key] = rule
        rules.append(rule)
    if not rules:
        source.eof("EMPTY_ACL", "expected at least one decision")
    if numbers:
        rules.sort(key=lambda rule: rule.seq)
    check_time(source.deadline)
    return Policy(source.role, name, tuple(rules), tuple(warnings))


def _packet(source: Source) -> Packet:
    point = None
    for line in source:
        if point is not None:
            line.fail("INVALID_PACKET", INVALID_PACKET)
        point = packet(line)
    if point is None:
        source.eof("INVALID_PACKET", INVALID_PACKET)
    return point


def _ticket(source: Source) -> tuple[Rule, tuple[Warning, ...]]:
    ticket = None
    warnings: list[Warning] = []
    for line in source:
        if ticket is not None or line.word not in ACTIONS:
            line.fail("INVALID_TICKET", INVALID_TICKET)
        ticket = decision(line, None, warnings)
    if ticket is None:
        source.eof("INVALID_TICKET", INVALID_TICKET)
    return ticket, tuple(warnings)


def parse(operation: str, inputs: dict[str, bytes], deadline: float) -> Request:
    if (not isinstance(operation, str) or not isinstance(inputs, dict)
            or _ROLES.get(operation) != tuple(inputs)
            or not all(isinstance(raw, bytes) for raw in inputs.values())):
        raise Diagnostic("USAGE", "request", 1, 1, "invalid operation or input roles", 2)
    if operation == "decide":
        acl = _policy(Source("acl", inputs["acl"], deadline))
        return Request(acl, point=_packet(Source("packet", inputs["packet"], deadline)))
    old = _policy(Source("old", inputs["old"], deadline))
    new = _policy(Source("new", inputs["new"], deadline), old.name)
    if operation == "diff":
        return Request(old, new)
    ticket, warnings = _ticket(Source("ticket", inputs["ticket"], deadline))
    return Request(old, new, ticket, warnings)


@public_call
def describe(operation: str, inputs: dict[str, bytes], *, deadline: float | None = None) -> tuple:
    """Return plain tuples in source role order, with rules in evaluation order."""
    end = deadline_for(deadline)
    request = parse(operation, inputs, end)
    result = [request.first.description()]
    if request.second is not None:
        result.append(request.second.description())
    if request.ticket is not None:
        rule = request.ticket
        result.append(("ticket", "ticket", rule.line, rule.column,
                       *rule[3:], request.ticket_warnings))
    if request.point is not None:
        result.append(("packet", "packet", *request.point))
    check_time(end)
    return tuple(result)
