"""Scan in physical order, keeping raw byte positions until syntax is complete."""

import re
from collections.abc import Iterator
from typing import NoReturn

from .diagnostics import Diagnostic, check_time

_BAD_BYTE = re.compile(rb"[^\t\x20-\x7e]")
_WORD = re.compile(r"\S+")
SHOW_DETAIL = "expected a configuration block, found display output"


class Line:
    def __init__(self, role: str, number: int, text: str):
        self.role = role
        self.number = number
        self.text = text
        # ASCII has already been checked. One character is one original byte.
        matches = tuple(_WORD.finditer(text))
        self.words = tuple(m[0] for m in matches)
        self.columns = tuple(m.start() + 1 for m in matches) + (len(text) + 1,)
        self.index = 0

    @property
    def word(self) -> str:
        return self.words[self.index] if self.index < len(self.words) else ""

    @property
    def column(self) -> int:
        return self.columns[self.index]

    def take(self) -> str:
        word = self.word
        self.index += 1
        return word

    def fail(self, code: str, detail: str, column: int | None = None) -> NoReturn:
        raise Diagnostic(code, self.role, self.number, column or self.column, detail, 2)

    def reject_counter(self) -> None:
        if self.word.startswith("("):
            self.fail("SHOW_OUTPUT", SHOW_DETAIL)


class Source:
    """The parser identifies the header, so pre-header blanks have no body cost."""

    def __init__(self, role: str, raw: bytes, deadline: float):
        self.role = role
        self.raw = raw
        self.deadline = deadline
        self.header: int | None = None

    def eof(self, code: str, detail: str) -> NoReturn:
        self._fail_at(len(self.raw), code, detail)

    def _fail_at(self, index: int, code: str, detail: str) -> NoReturn:
        line = self.raw.count(b"\n", 0, index) + 1
        column = index - self.raw.rfind(b"\n", 0, index)
        raise Diagnostic(code, self.role, line, column, detail, 2)

    def __iter__(self) -> Iterator[Line]:
        check_time(self.deadline)
        raw = self.raw
        limit = 4096 if self.role in ("ticket", "packet") else 1048576
        if len(raw) > limit:
            self._fail_at(limit, "INPUT_TOO_LARGE", "input byte limit exceeded")

        # Split only on LF. splitlines would silently consume bare CR and VT.
        start = 0
        number = 0
        while start < len(raw):
            check_time(self.deadline)
            number += 1
            if self.header is not None and number - self.header > 4096:
                raise Diagnostic("TOO_MANY_LINES", self.role, number, 1,
                                 "body line limit exceeded", 2)
            lf = raw.find(b"\n", start)
            end = len(raw) if lf < 0 else lf
            if lf >= 0 and end > start and raw[end - 1] == 13:
                end -= 1
            if end - start > 4096:
                raise Diagnostic("LINE_TOO_LONG", self.role, number, 4097,
                                 "line byte limit exceeded", 2)
            bad = _BAD_BYTE.search(raw, start, end)
            if bad:
                pos = bad.start()
                raise Diagnostic("BAD_BYTE", self.role, number, pos - start + 1,
                                 f"invalid byte 0x{raw[pos]:02X}", 2)
            content = raw[start:end]
            start = len(raw) if lf < 0 else lf + 1
            if content.strip(b" \t"):
                yield Line(self.role, number, content.decode("ascii"))
