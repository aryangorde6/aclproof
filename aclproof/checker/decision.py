"""One decision: action, protocol, addresses and destination port (§4.2)."""

import re
from typing import NamedTuple

from .diagnostics import Diagnostic, failure
from .lexer import Line, Token

ACTIONS = ("permit", "deny")
SELECTORS = ("ip", "tcp", "udp", "icmp")
PORT_SELECTORS = ("tcp", "udp")
OPERATORS = ("eq", "range", "lt", "gt", "neq")
LOGGING = ("log", "log-input")
TCP_FLAGS = ("syn", "ack", "fin", "psh", "rst", "urg")
UNSUPPORTED_KEYWORDS = (
    "established", "fragments", "time-range", "object-group", "dscp",
    "precedence", "tos", "option", "ttl", "match-all", "match-any", *TCP_FLAGS,
)  # fmt: skip
MAX_ADDRESS = 4_294_967_295
MAX_PORT = 65_535
MAX_DETAIL_BYTES = 32

_DECIMAL = re.compile(r"0|[1-9][0-9]*")
_LETTER = re.compile(r"[A-Za-z]")


class Decision(NamedTuple):
    """Inclusive bounds. line and column locate the action token."""

    line: int
    column: int
    seq: int | None
    action: str
    selector: str
    src_lo: int
    src_hi: int
    dst_lo: int
    dst_hi: int
    port_lo: int | None
    port_hi: int | None

    @property
    def key(self) -> tuple:
        """Identity for DUPLICATE_ACE (§4.2 item 4): no line, number or logging."""
        return self[3:]


class SourceWarning(NamedTuple):
    code: str
    role: str
    line: int
    column: int
    field: str
    low: int | None
    high: int | None


class Cursor:
    """Reads the tokens of one line from left to right."""

    def __init__(self, role: str, line: Line) -> None:
        self.role = role
        self.line = line
        self.index = 0

    def peek(self, ahead: int = 0) -> Token | None:
        position = self.index + ahead
        if position < len(self.line.tokens):
            return self.line.tokens[position]
        return None

    def advance(self) -> None:
        self.index += 1

    def error(self, code: str, detail: str, at: Token | None = None) -> Diagnostic:
        """Locate at a token, or one past the line for a missing one."""
        column = self.line.end_column if at is None else at.column
        return failure(code, self.role, self.line.number, column, detail)


def parse_decimal(text: str, highest: int) -> int | None:
    """Digits only, no sign and no leading zero (§4.1)."""
    # The length test keeps int() away from very long hostile tokens.
    if len(text) > len(str(highest)) or not _DECIMAL.fullmatch(text):
        return None
    value = int(text)
    return value if value <= highest else None


def parse_ipv4(text: str) -> int | None:
    octets = [parse_decimal(part, 255) for part in text.split(".")]
    if len(octets) != 4:
        return None
    value = 0
    for octet in octets:
        if octet is None:
            return None
        value = value * 256 + octet
    return value


def parse_decision(
    cursor: Cursor, action: Token, seq: int | None, is_ticket: bool
) -> tuple[Decision, list[SourceWarning]]:
    """Parse everything after an action that is already validated."""
    warnings: list[SourceWarning] = []
    selector = _parse_selector(cursor)
    source = _parse_address(cursor, "source", warnings)
    _refuse_keyword(cursor)
    token = cursor.peek()
    if token is not None and token.text in OPERATORS:
        raise cursor.error(
            "SOURCE_PORT", f"source port operator {token.text} unsupported", token
        )
    destination = _parse_address(cursor, "destination", warnings)
    ports = _parse_ports(cursor, selector)
    _parse_suffix(cursor, selector, is_ticket, warnings)
    decision = Decision(
        cursor.line.number, action.column, seq, action.text, selector,
        *source, *destination, *ports,
    )  # fmt: skip
    return decision, warnings


def _refuse_keyword(cursor: Cursor) -> None:
    """Name a known but unsupported selector at the current position (§4.3)."""
    token = cursor.peek()
    if token is None:
        return
    text = token.text
    if text in ("+", "-"):
        # "+ syn" is reported at the sign as "+syn".
        following = cursor.peek(1)
        if following is None or following.text not in TCP_FLAGS:
            return
        text += following.text
    is_signed_flag = text[0] in "+-" and text[1:] in TCP_FLAGS
    if text in UNSUPPORTED_KEYWORDS or is_signed_flag:
        raise cursor.error("UNSUPPORTED_KEYWORD", f"unsupported keyword {text}", token)


def _clip(token: Token) -> str:
    return token.text[:MAX_DETAIL_BYTES]


def _parse_selector(cursor: Cursor) -> str:
    _refuse_keyword(cursor)
    token = cursor.peek()
    if token is None or token.text in ("host", "any") or "." in token.text:
        raise cursor.error("MISSING_PROTOCOL", "expected protocol before source", token)
    if token.text not in SELECTORS:
        raise cursor.error(
            "UNSUPPORTED_PROTOCOL", f"unsupported protocol {_clip(token)}", token
        )
    cursor.advance()
    return token.text


def _parse_address(
    cursor: Cursor, side: str, warnings: list[SourceWarning]
) -> tuple[int, int]:
    """Return inclusive bounds for any, host A or A WILDCARD."""
    _refuse_keyword(cursor)
    token = cursor.peek()
    if token is not None and token.text == "any":
        cursor.advance()
        return 0, MAX_ADDRESS
    is_host = token is not None and token.text == "host"
    if is_host:
        cursor.advance()
        _refuse_keyword(cursor)
        token = cursor.peek()
    address = None if token is None else parse_ipv4(token.text)
    if token is None or address is None:
        raise cursor.error("BAD_ADDRESS", f"invalid {side} address", token)
    cursor.advance()
    if is_host:
        return address, address

    wildcard = _parse_wildcard(cursor, side)
    low = address & ~wildcard
    high = low + wildcard
    if low != address:
        warnings.append(
            SourceWarning(
                "MASKED_ADDRESS", cursor.role, cursor.line.number, token.column,
                side, low, high,
            )  # fmt: skip
        )
    return low, high


def _parse_wildcard(cursor: Cursor, side: str) -> int:
    _refuse_keyword(cursor)
    token = cursor.peek()
    wildcard = None if token is None else parse_ipv4(token.text)
    if wildcard is None:
        raise cursor.error("BAD_WILDCARD", f"invalid {side} wildcard", token)
    # Zeros followed only by ones: adding one leaves no shared bit (§4.2 item 1).
    if wildcard & (wildcard + 1):
        raise cursor.error(
            "UNSUPPORTED_WILDCARD", f"non-contiguous {side} wildcard", token
        )
    cursor.advance()
    return wildcard


def _parse_ports(cursor: Cursor, selector: str) -> tuple[int | None, int | None]:
    """Return inclusive destination ports, or None twice for ip and icmp."""
    _refuse_keyword(cursor)
    token = cursor.peek()
    has_ports = selector in PORT_SELECTORS
    if token is None or token.text not in OPERATORS:
        return (0, MAX_PORT) if has_ports else (None, None)
    if not has_ports or token.text not in ("eq", "range"):
        raise _unsupported_port(cursor, token)
    cursor.advance()
    if token.text == "eq":
        port = _parse_port(cursor, allow_www=selector == "tcp")
        return port, port
    low = _parse_port(cursor, allow_www=False)
    upper = cursor.peek()
    high = _parse_port(cursor, allow_www=False)
    if low >= high:
        raise cursor.error("BAD_RANGE", "expected increasing port bounds", upper)
    return low, high


def _parse_port(cursor: Cursor, allow_www: bool) -> int:
    _refuse_keyword(cursor)
    token = cursor.peek()
    if token is not None and token.text == "www" and allow_www:
        cursor.advance()
        return 80
    if token is not None and _LETTER.match(token.text):
        raise _unsupported_port(cursor, token)
    port = None if token is None else parse_decimal(token.text, MAX_PORT)
    if port is None:
        raise cursor.error("BAD_PORT", "expected port 0 to 65535", token)
    cursor.advance()
    return port


def _unsupported_port(cursor: Cursor, token: Token) -> Diagnostic:
    return cursor.error(
        "UNSUPPORTED_PORT", f"unsupported port token {_clip(token)}", token
    )


def _parse_suffix(
    cursor: Cursor, selector: str, is_ticket: bool, warnings: list[SourceWarning]
) -> None:
    """Accept one logging token on an ACL decision and nothing else.

    The first case that fits names the fault (§4.3):
    an unsupported keyword, a logging token on a ticket, "(" as display output,
    anything else right after an ICMP destination, then any other token.
    """
    _refuse_keyword(cursor)
    token = cursor.peek()
    if token is not None and token.text in LOGGING:
        if is_ticket:
            raise invalid_ticket(cursor, token)
        warnings.append(
            SourceWarning(
                "LOGGING_IGNORED", cursor.role, cursor.line.number, token.column,
                token.text, None, None,
            )  # fmt: skip
        )
        cursor.advance()
        _refuse_keyword(cursor)
        token = cursor.peek()
    elif token is not None and selector == "icmp" and token.text[0] != "(":
        raise cursor.error(
            "ICMP_QUALIFIER", f"unsupported ICMP qualifier {_clip(token)}", token
        )
    if token is None:
        return
    if token.text.startswith("("):
        raise display_output(cursor, token)
    raise cursor.error("EXTRA_TOKEN", f"unexpected token {_clip(token)}", token)


def display_output(cursor: Cursor, token: Token) -> Diagnostic:
    return cursor.error(
        "SHOW_OUTPUT", "expected a configuration block, found display output", token
    )


def invalid_ticket(cursor: Cursor, token: Token | None) -> Diagnostic:
    return cursor.error(
        "INVALID_TICKET", "expected one unnumbered decision without logging", token
    )
