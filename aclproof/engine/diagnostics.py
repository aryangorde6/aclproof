"""Public errors and the shared per-invocation deadline (§§4.3, 4.5)."""

from collections.abc import Callable
from functools import wraps
from time import monotonic
from typing import NoReturn, ParamSpec, TypeVar

P = ParamSpec("P")
T = TypeVar("T")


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


def public_call(function: Callable[P, T]) -> Callable[P, T]:
    """§4.3 exposes one fixed diagnostic for an unexpected program fault."""
    @wraps(function)
    def guarded(*args: P.args, **kwargs: P.kwargs) -> T:
        try:
            return function(*args, **kwargs)
        except Diagnostic:
            raise
        except Exception as cause:
            # Keep the cause for debugging, never interpolate input into the detail.
            raise Diagnostic("INTERNAL_ERROR", "request", 1, 1,
                             "internal error, no answer", 3) from cause

    return guarded
