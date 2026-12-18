"""The three input kinds: access list, ticket and packet (§4.1 to §4.3)."""

import re
from typing import NamedTuple

from .budget import Budget
from .decision import (
    ACTIONS,
    MAX_PORT,
    PORT_SELECTORS,
    Cursor,
    Decision,
    SourceWarning,
    display_output,
    invalid_ticket,
    parse_decimal,
    parse_decision,
    parse_ipv4,
)
from .diagnostics import Diagnostic, failure, usage_error
from .lexer import Line, Token, check_size, end_of_file, lex_line, raw_lines

ROLES = {
    "decide": ("acl", "packet"),
    "diff": ("old", "new"),
    "check": ("old", "new", "ticket"),
}
MAX_ACL_BYTES = 1_048_576
MAX_SMALL_BYTES = 4_096
MAX_BODY_LINES = 4_096
MAX_SEQUENCE = 2_147_483_647
MAX_REMARK_BYTES = 100
PROTOCOL_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1}

_HEADER_KEYWORDS = ("ip", "access-list", "extended")
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]{0,29}")
_ALL_DIGITS = re.compile(r"[0-9]+")


class Acl(NamedTuple):
    role: str
    name: str
    decisions: tuple[Decision, ...]  # in evaluation order
    warnings: tuple[SourceWarning, ...]


class Ticket(NamedTuple):
    decision: Decision
    warnings: tuple[SourceWarning, ...]


class Packet(NamedTuple):
    protocol: int
    src: int
    dst: int
    port: int | None


class Sources(NamedTuple):
    """Every input of one request. Roles the operation lacks are None."""

    acls: tuple[Acl, ...]
    ticket: Ticket | None
    packet: Packet | None


def parse_sources(operation: str, inputs: dict[str, bytes], budget: Budget) -> Sources:
    """Validate every role in §4.1 order and raise the first Diagnostic."""
    _check_invocation(operation, inputs)
    budget.check_time()
    acls: list[Acl] = []
    ticket = packet = None
    for role, data in inputs.items():
        if role == "ticket":
            ticket = parse_ticket(data, budget)
        elif role == "packet":
            packet = parse_packet(data, budget)
        else:
            required_name = acls[0].name if acls else None
            acls.append(parse_acl(role, data, required_name, budget))
    return Sources(tuple(acls), ticket, packet)


def _check_invocation(operation: str, inputs: dict[str, bytes]) -> None:
    if not isinstance(operation, str) or not isinstance(inputs, dict):
        raise usage_error()
    if tuple(inputs) != ROLES.get(operation):
        raise usage_error()
    if not all(isinstance(data, bytes) for data in inputs.values()):
        raise usage_error()


def parse_acl(
    role: str, data: bytes, required_name: str | None, budget: Budget
) -> Acl:
    """Parse one block. required_name is the old name when reading new."""
    check_size(role, data, MAX_ACL_BYTES)
    name = None
    header_line = 0
    body = _Body(role)
    for number, raw in raw_lines(data, budget):
        if name is not None and number > header_line + MAX_BODY_LINES:
            raise failure(
                "TOO_MANY_LINES", role, number, 1, "body line limit exceeded"
            )
        line = lex_line(role, number, raw)
        if not line.tokens:
            continue
        cursor = Cursor(role, line)
        _refuse_display(cursor)
        if name is None:
            name = _parse_header(cursor, required_name)
            header_line = number
        else:
            body.add(cursor)
    if name is None or not body.decisions:
        line_number, column = end_of_file(data)
        raise failure(
            "EMPTY_ACL", role, line_number, column, "expected at least one decision"
        )
    return Acl(role, name, body.in_evaluation_order(), tuple(body.warnings))


def _refuse_display(cursor: Cursor) -> None:
    """Recognize pasted display output before any other check (§4.3)."""
    tokens = cursor.line.tokens
    first = tokens[0]
    heading = tuple(token.text for token in tokens[:4])
    if (
        first.text == "show"
        or first.text.endswith(("#", ">"))
        or heading == ("Extended", "IP", "access", "list")
        or heading == ("Standard", "IP", "access", "list")
    ):
        raise display_output(cursor, first)


def _parse_header(cursor: Cursor, required_name: str | None) -> str:
    first = cursor.peek()
    if first is not None and first.text in ("access-list", "ipv6"):
        form = "ipv6" if first.text == "ipv6" else "numbered"
        raise cursor.error("UNSUPPORTED_ACL", f"unsupported ACL {form}", first)
    for keyword in _HEADER_KEYWORDS:
        token = cursor.peek()
        if token is None or token.text != keyword:
            if token is not None and (keyword, token.text) == ("extended", "standard"):
                raise cursor.error("UNSUPPORTED_ACL", "unsupported ACL standard", token)
            raise _bad_header(cursor, token)
        cursor.advance()

    name = cursor.peek()
    if name is not None and _ALL_DIGITS.fullmatch(name.text):
        raise cursor.error("UNSUPPORTED_ACL", "unsupported ACL numbered", name)
    if name is None or not _NAME.fullmatch(name.text):
        raise _bad_header(cursor, name)
    cursor.advance()

    surplus = cursor.peek()
    if surplus is not None:
        if surplus.text.startswith("("):
            raise display_output(cursor, surplus)
        raise _bad_header(cursor, surplus)
    if required_name is not None and name.text != required_name:
        raise cursor.error("NAME_MISMATCH", "ACL names differ", name)
    return name.text


def _bad_header(cursor: Cursor, token: Token | None) -> Diagnostic:
    return cursor.error(
        "BAD_HEADER", "expected ip access-list extended NAME", token
    )


class _Body:
    """Collects the decisions of one block and refuses conflicts between them."""

    def __init__(self, role: str) -> None:
        self.role = role
        self.decisions: list[Decision] = []
        self.warnings: list[SourceWarning] = []
        self._first_number: dict[int, tuple[int, int]] = {}
        self._first_key: dict[tuple, tuple[int, int]] = {}

    def add(self, cursor: Cursor) -> None:
        """Check one body line in the order §4.3 fixes for overlapping errors."""
        first = cursor.line.tokens[0]
        second = cursor.peek(1)
        if first.text == "ip" and second is not None and second.text == "access-list":
            raise cursor.error("MULTIPLE_ACLS", "one ACL per file", first)

        seq = _parse_sequence(cursor)
        token = cursor.peek()
        if token is not None and token.text == "remark":
            _check_remark(cursor)
            return
        if token is None or token.text not in ACTIONS:
            raise cursor.error("BAD_ACTION", "expected permit or deny", token)
        if self.decisions and (self.decisions[0].seq is None) != (seq is None):
            raise cursor.error("MIXED_SEQUENCE", "mixed sequence numbering", first)
        cursor.advance()
        decision, warnings = parse_decision(cursor, token, seq, is_ticket=False)
        self._refuse_duplicates(cursor, decision, first, token)
        self.decisions.append(decision)
        self.warnings.extend(warnings)

    def _refuse_duplicates(
        self, cursor: Cursor, decision: Decision, number: Token, action: Token
    ) -> None:
        line = cursor.line.number
        if decision.seq is not None:
            earlier = self._first_number.setdefault(
                decision.seq, (line, number.column)
            )
            if earlier != (line, number.column):
                raise cursor.error(
                    "DUPLICATE_SEQUENCE",
                    f"sequence first used at {earlier[0]}:{earlier[1]}",
                    number,
                )
        earlier = self._first_key.setdefault(decision.key, (line, action.column))
        if earlier != (line, action.column):
            raise cursor.error(
                "DUPLICATE_ACE",
                f"decision first used at {earlier[0]}:{earlier[1]}",
                action,
            )

    def in_evaluation_order(self) -> tuple[Decision, ...]:
        if self.decisions[0].seq is None:
            return tuple(self.decisions)
        return tuple(sorted(self.decisions, key=lambda decision: decision.seq))


def _parse_sequence(cursor: Cursor) -> int | None:
    """Consume a leading number. A digit or sign commits the token to be one."""
    token = cursor.line.tokens[0]
    if token.text[0] not in "0123456789+-":
        return None
    number = parse_decimal(token.text, MAX_SEQUENCE)
    if not number:
        raise cursor.error("BAD_SEQUENCE", "expected sequence 1 to 2147483647", token)
    cursor.advance()
    return number


def _check_remark(cursor: Cursor) -> None:
    """Validate a remark's text. Nothing else of it is kept (§4.2 item 3)."""
    text_token = cursor.peek(1)
    detail = f"remark requires 1 to {MAX_REMARK_BYTES} bytes"
    if text_token is None:
        raise cursor.error("BAD_REMARK", detail)
    start = text_token.column - 1
    text = cursor.line.text[start:].rstrip(" \t")
    if len(text) > MAX_REMARK_BYTES:
        excess = Token("", text_token.column + MAX_REMARK_BYTES)
        raise cursor.error("BAD_REMARK", detail, excess)


def parse_ticket(data: bytes, budget: Budget) -> Ticket:
    check_size("ticket", data, MAX_SMALL_BYTES)
    ticket = None
    for number, raw in raw_lines(data, budget):
        line = lex_line("ticket", number, raw)
        if not line.tokens:
            continue
        cursor = Cursor("ticket", line)
        action = line.tokens[0]
        if ticket is not None or action.text not in ACTIONS:
            raise invalid_ticket(cursor, action)
        cursor.advance()
        decision, warnings = parse_decision(cursor, action, None, is_ticket=True)
        ticket = Ticket(decision, tuple(warnings))
    if ticket is None:
        line_number, column = end_of_file(data)
        raise failure(
            "INVALID_TICKET", "ticket", line_number, column,
            "expected one unnumbered decision without logging",
        )  # fmt: skip
    return ticket


def parse_packet(data: bytes, budget: Budget) -> Packet:
    check_size("packet", data, MAX_SMALL_BYTES)
    packet = None
    for number, raw in raw_lines(data, budget):
        line = lex_line("packet", number, raw)
        if not line.tokens:
            continue
        if packet is not None:
            raise _invalid_packet(number, line.tokens[0].column)
        packet = _parse_packet_line(line)
    if packet is None:
        raise _invalid_packet(*end_of_file(data))
    return packet


def _parse_packet_line(line: Line) -> Packet:
    """Protocol, source, destination, and a port for TCP and UDP only."""
    values: list[int] = []
    has_port = False
    for index, token in enumerate(line.tokens):
        if index == 0:
            value = PROTOCOL_NUMBERS.get(token.text)
            if value is None:
                value = parse_decimal(token.text, 255)
            has_port = value in (PROTOCOL_NUMBERS[name] for name in PORT_SELECTORS)
        elif index <= 2:
            value = parse_ipv4(token.text)
        elif index == 3 and has_port:
            value = parse_decimal(token.text, MAX_PORT)
        else:
            value = None
        if value is None:
            raise _invalid_packet(line.number, token.column)
        values.append(value)
    if len(values) < (4 if has_port else 3):
        raise _invalid_packet(line.number, line.end_column)
    return Packet(values[0], values[1], values[2], values[3] if has_port else None)


def _invalid_packet(line: int, column: int) -> Diagnostic:
    return failure(
        "INVALID_PACKET", "packet", line, column,
        "expected unfragmented protocol source destination and applicable port",
    )  # fmt: skip
