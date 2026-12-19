"""Public errors and the shared per-invocation deadline (§§4.3, 4.5)."""

from time import monotonic
from typing import NoReturn


class Diagnostic(Exception):
    def __init__(self, code: str, role: str, line: int, column: int, detail: str,
                 exit_status: int):
        super().__init__(code, role, line, column, detail, exit_status)
        self.code = code
        self.role = role
        self.line = line
        self.column = column
        self.detail = detail
        self.exit_status = exit_status

    def __str__(self) -> str:
        return f"{self.code} {self.role}:{self.line}:{self.column} {self.detail}"


def expire(reason: str) -> NoReturn:
    raise Diagnostic("INDETERMINATE", "request", 1, 1, f"limit {reason} exceeded", 3)


def check_time(deadline: float) -> None:
    if monotonic() >= deadline:
        expire("time")


def deadline_for(deadline: float | None) -> float:
    return monotonic() + 5 if deadline is None else deadline
