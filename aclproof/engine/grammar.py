"""One decision or packet, with left-to-right field dispatch (§§4.2–4.3)."""

from typing import NamedTuple

from .source import Line

MAX_ADDRESS = 2**32 - 1
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1}
ACTIONS = ("permit", "deny")
_OPERATORS = {"eq", "range", "lt", "gt", "neq"}
_FLAGS = {"syn", "ack", "fin", "psh", "rst", "urg"}
_KEYWORDS = {
    "established", "fragments", "time-range", "object-group", "dscp",
    "precedence", "tos", "option", "ttl", "match-all", "match-any",
} | {sign + flag for flag in _FLAGS for sign in ("", "+", "-")}
INVALID_TICKET = "expected one unnumbered decision without logging"
INVALID_PACKET = "expected unfragmented protocol source destination and applicable port"


class Rule(NamedTuple):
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


class Packet(NamedTuple):
    protocol: int
    src: int
    dst: int
    port: int | None


Warning = tuple[str, str, int, int, str, int | None, int | None]


def decimal(word: str, high: int) -> int | None:
    # A valid field has at most ten digits. Bound conversion independently
    # of the interpreter's configurable decimal length limit.
    if len(word) > 10 or not word.isdigit() or (len(word) > 1 and word[0] == "0"):
        return None
    value = int(word)
    return value if value <= high else None


def _ipv4(word: str) -> int | None:
    parts = word.split(".")
    if len(parts) != 4:
        return None
    value = 0
    for part in parts:
        octet = decimal(part, 255)
        if octet is None:
            return None
        value = (value << 8) | octet
    return value


def _field(line: Line) -> str:
    """Unsupported keywords take precedence only at the current grammar slot."""
    word = line.word
    if word in ("-", "+") and line.index + 1 < len(line.words):
        flag = line.words[line.index + 1]
        if flag in _FLAGS:
            word += flag
    if word in _KEYWORDS:
        line.fail("UNSUPPORTED_KEYWORD", f"unsupported keyword {word}")
    return word


def _address(line: Line, side: str, warnings: list[Warning]) -> tuple[int, int]:
    word = _field(line)
    if word == "any":
        line.take()
        return 0, MAX_ADDRESS
    host = word == "host"
    if host:
        line.take()
    base = _ipv4(_field(line))
    if base is None:
        line.fail("BAD_ADDRESS", f"invalid {side} address")
    column = line.column
    line.take()
    if host:
        return base, base

    mask = _ipv4(_field(line))
    if mask is None:
        line.fail("BAD_WILDCARD", f"invalid {side} wildcard")
    # A suffix of one bits is exactly 2**k - 1, including k=0 and k=32.
    if mask & (mask + 1):
        line.fail("UNSUPPORTED_WILDCARD", f"non-contiguous {side} wildcard")
    line.take()
    low = base & ~mask
    if low != base:
        warnings.append(("MASKED_ADDRESS", line.role, line.number, column,
                         side, low, low + mask))
    return low, low + mask


def _port(line: Line, allow_www: bool) -> int:
    token = _field(line)
    if token == "www" and allow_www:
        line.take()
        return 80
    if token[:1].isalpha():
        line.fail("UNSUPPORTED_PORT", f"unsupported port token {token[:32]}")
    value = decimal(token, 65535)
    if value is None:
        line.fail("BAD_PORT", "expected port 0 to 65535")
    line.take()
    return value


def _ports(line: Line, selector: str) -> tuple[int | None, int | None]:
    op = _field(line)
    transport = selector in ("tcp", "udp")
    if op not in _OPERATORS:
        return (0, 65535) if transport else (None, None)
    if not transport or op not in ("eq", "range"):
        line.fail("UNSUPPORTED_PORT", f"unsupported port token {op}")
    line.take()
    low = _port(line, selector == "tcp" and op == "eq")
    if op == "eq":
        return low, low
    column = line.column
    high = _port(line, False)
    if high <= low:
        line.fail("BAD_RANGE", "expected increasing port bounds", column)
    return low, high


def decision(line: Line, seq: int | None, warnings: list[Warning]) -> Rule:
    """The caller validates the action and numbering mode before entry."""
    column = line.column
    action = line.take()
    selector = _field(line)
    if selector in ("", "host", "any") or "." in selector:
        line.fail("MISSING_PROTOCOL", "expected protocol before source")
    if selector != "ip" and selector not in PROTOCOLS:
        line.fail("UNSUPPORTED_PROTOCOL", f"unsupported protocol {selector[:32]}")
    line.take()
    src = _address(line, "source", warnings)
    if line.word in _OPERATORS:
        line.fail("SOURCE_PORT", f"source port operator {line.word} unsupported")
    dst = _address(line, "destination", warnings)
    ports = _ports(line, selector)

    line.reject_counter()
    if line.word in ("log", "log-input"):
        if line.role == "ticket":
            line.fail("INVALID_TICKET", INVALID_TICKET)
        warnings.append(("LOGGING_IGNORED", line.role, line.number, line.column,
                         line.word, None, None))
        line.take()
    elif line.word and selector == "icmp":
        line.fail("ICMP_QUALIFIER", f"unsupported ICMP qualifier {line.word[:32]}")
    if line.word:
        line.reject_counter()
        line.fail("EXTRA_TOKEN", f"unexpected token {_field(line)[:32]}")
    return Rule(line.number, column, seq, action, selector, *src, *dst, *ports)


def packet(line: Line) -> Packet:
    proto = PROTOCOLS.get(line.word)
    if proto is None:
        proto = decimal(line.word, 255)
    if proto is None:
        line.fail("INVALID_PACKET", INVALID_PACKET)
    line.take()
    src = _ipv4(line.word)
    if src is None:
        line.fail("INVALID_PACKET", INVALID_PACKET)
    line.take()
    dst = _ipv4(line.word)
    if dst is None:
        line.fail("INVALID_PACKET", INVALID_PACKET)
    line.take()
    port = None
    if proto in (6, 17):
        port = decimal(line.word, 65535)
        if port is None:
            line.fail("INVALID_PACKET", INVALID_PACKET)
        line.take()
    if line.word:
        line.fail("INVALID_PACKET", INVALID_PACKET)
    return Packet(proto, src, dst, port)
