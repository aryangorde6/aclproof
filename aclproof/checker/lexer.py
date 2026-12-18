"""Raw bytes to located tokens, with the §4.1 source limits."""

import re
from collections.abc import Iterator
from typing import NamedTuple

from .budget import Budget, locate
from .diagnostics import failure

MAX_LINE_BYTES = 4_096

_FORBIDDEN_BYTE = re.compile(rb"[^\t\x20-\x7e]")
_TOKEN = re.compile(r"[^ \t]+")


class Token(NamedTuple):
    text: str
    column: int


class Line(NamedTuple):
    number: int
    text: str
    tokens: tuple[Token, ...]

    @property
    def end_column(self) -> int:
        """Where a missing operand is reported: one past the raw content."""
        return len(self.text) + 1


def check_size(role: str, data: bytes, limit: int) -> None:
    if len(data) > limit:
        line, column = locate(data, limit)
        raise failure(
            "INPUT_TOO_LARGE", role, line, column, "input byte limit exceeded"
        )


def end_of_file(data: bytes) -> tuple[int, int]:
    return locate(data, len(data))


def raw_lines(data: bytes, budget: Budget) -> Iterator[tuple[int, bytes]]:
    """Yield each physical line without its LF or CRLF.

    A CR that no LF follows stays in the content, where it is a bad byte.
    """
    pieces = data.split(b"\n")
    unterminated = pieces.pop()
    for number, piece in enumerate(pieces, 1):
        budget.check_time()
        yield number, piece[:-1] if piece.endswith(b"\r") else piece
    if unterminated:
        budget.check_time()
        yield len(pieces) + 1, unterminated


def lex_line(role: str, number: int, raw: bytes) -> Line:
    """Check one line's length, then its encoding, then split it (§4.3)."""
    if not raw:
        # A megabyte of newlines is legal input, so keep blank lines cheap.
        return Line(number, "", ())
    if len(raw) > MAX_LINE_BYTES:
        raise failure(
            "LINE_TOO_LONG", role, number, MAX_LINE_BYTES + 1,
            "line byte limit exceeded",
        )  # fmt: skip
    forbidden = _FORBIDDEN_BYTE.search(raw)
    if forbidden:
        offset = forbidden.start()
        raise failure(
            "BAD_BYTE", role, number, offset + 1, f"invalid byte 0x{raw[offset]:02X}"
        )
    text = raw.decode("ascii")
    tokens = tuple(
        Token(match.group(), match.start() + 1) for match in _TOKEN.finditer(text)
    )
    return Line(number, text, tokens)
