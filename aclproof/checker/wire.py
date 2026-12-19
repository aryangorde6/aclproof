"""Proof bytes to typed records (§4.4). Every byte is treated as hostile.

A record is one flat JSON array. This module never calls a JSON decoder: the
pattern below admits only flat arrays of short numbers, plain strings, true,
false and null, so nesting, escapes, padding and long numbers never match.
"""

import re
from typing import NamedTuple

from .budget import Budget
from .diagnostics import rejected

MAX_RECORD_BYTES = 512

# A string holds any byte from space to tilde except the quote and the backslash,
# so an escape cannot be written. _ANY_VALUE splits a line into values, and is
# only used once _RECORD has matched all of it: both then see the same values.
_VALUE = rb'"[ !#-\[\]-~]*"|(?:0|[1-9][0-9]{0,9})|true|false|null'
_ANY_VALUE = re.compile(_VALUE)
_RECORD = re.compile(rb"\[(?:" + _VALUE + rb")(?:,(?:" + _VALUE + rb"))*\]")
_LITERALS = {b"true": True, b"false": False, b"null": None}

Value = str | int | bool | None

# Field types after the kind, from the §4.4 table. S string, U unsigned, B boolean;
# a question mark also allows null.
FIELD_TYPES = {
    "header": ("U", "U", "S", "S", "S"),
    "input": ("S", "U", "S"),
    "point": ("U", "U", "U", "U?", "U", "U?", "S"),
    "root": ("S",),
    "split": ("S", "U"),
    "leaf": ("U", "U?", "S", "U", "U?", "S", "B?"),
    "warning": ("S", "U", "U", "S", "S", "U?", "U?"),
    "witness": ("S", "U", "U", "U", "U?", "U", "U?", "S", "S", "U", "U?", "S"),
    "summary": ("S", "B?", "U", "U", "U"),
    "end": (),
}
_PYTHON_TYPES = {"S": str, "U": int, "B": bool}


class Record(NamedTuple):
    line: int
    kind: str
    fields: tuple[Value, ...]


class ProofReader:
    """Hands out one record at a time and rejects the first malformed one."""

    def __init__(self, proof: bytes, budget: Budget) -> None:
        self._proof = proof
        self._budget = budget
        self._offset = 0
        self._line = 0

    def read(self) -> Record:
        """Return the next record. Ending early is coverage (§4.5)."""
        self._budget.check_time()
        self._line += 1
        if self._offset == len(self._proof):
            raise rejected(self._line, "coverage")
        # An LF later than this makes the record too long, so stop looking there.
        limit = self._offset + MAX_RECORD_BYTES + 1
        end = self._proof.find(b"\n", self._offset, limit)
        if end < 0:
            raise rejected(self._line, "format")
        content = self._proof[self._offset : end]
        self._offset = end + 1
        return self._decode(content)

    def expect(self, kind: str) -> Record:
        """Read a record that must have this kind at this position."""
        record = self.read()
        if record.kind != kind:
            raise rejected(record.line, "coverage")
        return record

    def expect_end_of_proof(self) -> None:
        if self._offset != len(self._proof):
            extra = self.read()
            raise rejected(extra.line, "coverage")

    def _decode(self, content: bytes) -> Record:
        if not _RECORD.fullmatch(content):
            raise rejected(self._line, "format")
        values = [_value(token) for token in _ANY_VALUE.findall(content)]
        kind, fields = values[0], tuple(values[1:])
        types = FIELD_TYPES.get(kind) if isinstance(kind, str) else None
        if types is None or len(types) != len(fields):
            raise rejected(self._line, "format")
        if not all(map(_has_type, fields, types)):
            raise rejected(self._line, "format")
        return Record(self._line, kind, fields)


def _value(token: bytes) -> Value:
    if token.startswith(b'"'):
        return token[1:-1].decode("ascii")
    if token in _LITERALS:
        return _LITERALS[token]
    return int(token)


def _has_type(value: Value, name: str) -> bool:
    if value is None:
        return name.endswith("?")
    # Exact type, because bool is a subclass of int.
    return type(value) is _PYTHON_TYPES[name[0]]
