"""The one way this package reports a failure: a Diagnostic (§4.3)."""

# Every other code in the §4.3 table refuses an input and exits 2.
_EXIT_3 = ("INDETERMINATE", "CHECK_FAILED", "INTERNAL_ERROR")


class Diagnostic(Exception):
    """One located failure. str() gives the line the CLI prints."""

    def __init__(
        self,
        code: str,
        role: str,
        line: int,
        column: int,
        detail: str,
        exit_status: int,
    ) -> None:
        super().__init__(code, role, line, column, detail, exit_status)
        self.code = code
        self.role = role
        self.line = line
        self.column = column
        self.detail = detail
        self.exit_status = exit_status

    def __str__(self) -> str:
        return f"{self.code} {self.role}:{self.line}:{self.column} {self.detail}"


def failure(code: str, role: str, line: int, column: int, detail: str) -> Diagnostic:
    """Build a Diagnostic with the exit status its code always has."""
    return Diagnostic(code, role, line, column, detail, 3 if code in _EXIT_3 else 2)


def usage_error() -> Diagnostic:
    return failure("USAGE", "request", 1, 1, "invalid operation or input roles")


def rejected(proof_line: int, reason: str) -> Diagnostic:
    """A proof rejected at one of its records (§4.5, failure handling)."""
    return failure(
        "CHECK_FAILED", "proof", proof_line, 1, f"verification failed {reason}"
    )


def exhausted(role: str, line: int, column: int, limit: str) -> Diagnostic:
    return failure("INDETERMINATE", role, line, column, f"limit {limit} exceeded")


def internal_error() -> Diagnostic:
    return failure("INTERNAL_ERROR", "request", 1, 1, "internal error, no answer")
