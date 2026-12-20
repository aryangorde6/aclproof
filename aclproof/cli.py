"""The command line: read each file once, run both halves, print what was verified.

The engine finds an answer and writes a proof of it. The checker shares no code
with the engine: it parses the same bytes again and verifies the proof. If the
two disagree about anything, the answer is withheld and the exit status is 3.
"""

import os
import sys
import time
from dataclasses import dataclass

ROLES = {
    "decide": ("acl", "packet"),
    "diff": ("old", "new"),
    "check": ("old", "new", "ticket"),
}

# Reading one byte past a limit is enough for the parsers to refuse the input,
# so an endless file is never loaded.
BYTE_LIMITS = {
    "acl": 1_048_576,
    "old": 1_048_576,
    "new": 1_048_576,
    "packet": 4_096,
    "ticket": 4_096,
    "proof": 4_194_304,
}

RUN_SECONDS = 5.0  # of work, counted from when the inputs have arrived

USAGE = """\
aclproof: does this firewall change do only what the ticket says?

  python3 -m aclproof check OLD NEW TICKET [--proof FILE]
      Compare the new access list with the old one plus a one-line ticket.
  python3 -m aclproof diff OLD NEW [--proof FILE]
      Find packets that the two lists decide differently.
  python3 -m aclproof decide ACL PACKET [--proof FILE]
      Say which line decides one packet.
  python3 -m aclproof verify (check|diff|decide) FILES... PROOF
      Verify a saved proof again, with the checker alone.

OLD, NEW and ACL each hold one `ip access-list extended NAME` block. TICKET and
PACKET each hold one line. --proof saves the proof once it has been verified.

Exit status: 0 for EXACT, UNCHANGED or a decision; 1 for MISSING, UNEXPECTED,
MISSING+UNEXPECTED or CHANGED; 2 when an input is refused or a file cannot be
read or written; 3 when there is no verified answer.
"""

HEADLINES = {
    "EXACT": "the change does what the ticket says and nothing else",
    "MISSING": "part of the ticket was not done",
    "UNEXPECTED": "traffic outside the ticket changed",
    "MISSING+UNEXPECTED": "part of the ticket was not done, and traffic outside it changed",
    "UNCHANGED": "the two lists decide every packet the same way",
    "CHANGED": "the two lists decide some packets differently",
}

PROTOCOL_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}
PAST = {"permit": "permitted", "deny": "denied"}
PORT_OPERATORS = {"eq", "range", "lt", "gt", "neq"}


@dataclass(frozen=True)
class Failure:
    """One refusal, in the order it is printed."""

    code: str
    role: str
    line: int
    column: int
    detail: str
    exit_status: int

    def __str__(self) -> str:
        return f"{self.code} {self.role}:{self.line}:{self.column} {self.detail}"


class Stop(Exception):
    """Carries the one failure that ends a run."""

    def __init__(self, failure: Failure):
        super().__init__(str(failure))
        self.failure = failure


@dataclass(frozen=True)
class Request:
    operation: str
    paths: tuple
    proof_in: str | None  # given only to `verify`
    proof_out: str | None  # given only with --proof


# --- What the user asked for ------------------------------------------------


def parse_request(argv: list) -> Request:
    args = list(argv)
    proof_out = None
    if "--proof" in args:
        at = args.index("--proof")
        if at + 1 >= len(args):
            raise Stop(_usage_failure())
        proof_out = args[at + 1]
        del args[at : at + 2]
    verify_only = args[:1] == ["verify"]
    if verify_only:
        args = args[1:]
    if not args or args[0] not in ROLES:
        raise Stop(_usage_failure())
    operation, paths = args[0], args[1:]
    proof_in = None
    if verify_only:
        if proof_out is not None or not paths:
            raise Stop(_usage_failure())
        proof_in = paths.pop()
    if len(paths) != len(ROLES[operation]):
        raise Stop(_usage_failure())
    return Request(operation, tuple(paths), proof_in, proof_out)


def _usage_failure() -> Failure:
    return Failure("USAGE", "request", 1, 1, "invalid operation or input roles", 2)


def read_bounded(role: str, path: str) -> bytes:
    """Read at most one byte past the role's limit. The path is never printed."""
    try:
        with open(path, "rb") as stream:
            return stream.read(BYTE_LIMITS[role] + 1)
    except OSError:
        raise Stop(Failure("IO_ERROR", role, 1, 1, "cannot read input", 2)) from None


# --- Agreement between the two parsers --------------------------------------


def require_same_reading(engine, checker, operation: str, inputs: dict, deadline: float) -> None:
    """Stop unless both packages read the inputs the same way, or refuse them the same way."""
    engine_view, engine_refusal = _describe(engine, operation, inputs, deadline)
    checker_view, checker_refusal = _describe(checker, operation, inputs, deadline)
    refusals = [r for r in (engine_refusal, checker_refusal) if r is not None]
    for refusal in refusals:
        if refusal.code in ("INDETERMINATE", "IO_ERROR"):
            raise Stop(refusal)  # out of time is not a disagreement about the text
    if len(refusals) == 2 and engine_refusal == checker_refusal:
        raise Stop(checker_refusal)
    if refusals:
        first = min(refusals, key=lambda r: _place(operation, r.role, r.line, r.column))
        raise Stop(_parser_failure(first.role, first.line, first.column))
    if engine_view != checker_view:
        raise Stop(_parser_failure(*_first_difference(operation, engine_view, checker_view)))


def _describe(package, operation: str, inputs: dict, deadline: float):
    try:
        return package.describe(operation, dict(inputs), deadline=deadline), None
    except package.Diagnostic as refusal:
        return None, _as_failure(refusal)


def _first_difference(operation: str, left: tuple, right: tuple) -> tuple:
    """The earliest place (role, line, column) where two descriptions differ."""
    for role, a, b in zip(ROLES[operation], left, right):
        if a == b:
            continue
        places = []
        if a[0] == b[0] == "acl" and a[2] == b[2]:  # two readings of a list with one name
            places += [decision[:2] for decision in _disputed(a[3], b[3])]
            places += [warning[2:4] for warning in _disputed(a[4], b[4])]
        elif a[0] == b[0] == "ticket":
            places += [a[2:4], b[2:4]]
        return (role, *min(places, default=(1, 1)))
    return ROLES[operation][0], 1, 1


def _disputed(a: tuple, b: tuple) -> set:
    """Entries that only one side has or, if both have the same ones, those out of order."""
    moved = {entry for x, y in zip(a, b) if x != y for entry in (x, y)}
    return set(a) ^ set(b) or moved


def _place(operation: str, role: str, line: int, column: int) -> tuple:
    order = ("request", *ROLES[operation])
    return (order.index(role) if role in order else len(order), line, column)


def _parser_failure(role: str, line: int, column: int) -> Failure:
    return Failure("CHECK_FAILED", role, line, column, "verification failed parser", 3)


def _as_failure(d) -> Failure:
    return Failure(d.code, d.role, d.line, d.column, d.detail, d.exit_status)


# --- The verified answer ------------------------------------------------------


def report(result) -> list:
    """The lines printed for a verified result. Every fact in them comes from the checker."""
    if result.point is not None:
        protocol, src, dst, port, line, seq, action = result.point
        return [
            f"{result.verdict}: {_packet(protocol, src, dst, port)}",
            f"decided by {_winner(line, seq)}",
        ]
    lines = [f"{result.verdict}: {HEADLINES[result.verdict]}"]
    for witness in result.witnesses:
        lines += _explain(witness)
    if result.already_satisfied:
        lines.append("note: the old list already did what the ticket asks")
    lines.append(f"checked independently: {result.leaf_count} regions")
    return lines


def _explain(witness: tuple) -> list:
    """One packet that shows the finding, then the lines that decide it."""
    (category, protocol, src, dst, port, old_line, old_seq, old_action,
     expected, new_line, new_seq, new_action) = witness
    finding = f"{category}: {_packet(protocol, src, dst, port)}"
    old = f"{PAST[old_action]} by {_winner(old_line, old_seq, 'old ')}"
    new = f"{PAST[new_action]} by {_winner(new_line, new_seq, 'new ')}"
    if category == "MISSING":
        return [finding, f"  the ticket says {expected}, but it is {new}"]
    if category == "UNEXPECTED":
        return [finding, f"  not in the ticket: was {old}, now {new}"]
    return [finding, f"  was {old}, now {new}"]


def _winner(line: int, seq, side: str = "") -> str:
    if line == 0:
        return f"the {side}implicit deny (no line matched)"
    return f"{side}line {line}" + ("" if seq is None else f" (sequence {seq})")


def _packet(protocol: int, src: int, dst: int, port) -> str:
    name = PROTOCOL_NAMES.get(protocol, f"protocol {protocol}")
    text = f"{name} {_dotted(src)} -> {_dotted(dst)}"
    return text if port is None else f"{text} port {port}"


def _dotted(address: int) -> str:
    return ".".join(str(address >> shift & 255) for shift in (24, 16, 8, 0))


def refuse_to_overwrite_an_input(request: Request) -> None:
    """`--proof OLD` would replace the user's access list with a proof."""
    if request.proof_out is None or not os.path.exists(request.proof_out):
        return
    for path in request.paths:
        if os.path.exists(path) and os.path.samefile(path, request.proof_out):
            raise Stop(_proof_not_saved())


def _proof_not_saved() -> Failure:
    return Failure("IO_ERROR", "proof", 1, 1, "cannot write proof", 2)


def save_proof(path: str, proof: bytes) -> None:
    """Write the whole proof or nothing, so a failed run never leaves half a file.

    The unfinished file has a short name of its own, because adding to a long name
    could make it too long.
    """
    if os.path.exists(path) and not os.path.isfile(path):
        raise Stop(_proof_not_saved())  # a pipe or a device must not become a file
    temporary = os.path.join(os.path.dirname(path), f".aclproof-{os.getpid()}.part")
    created = False
    try:
        with open(temporary, "xb") as stream:  # x: never write into someone else's file
            created = True
            if os.path.exists(path):  # a private proof stays private when it is replaced
                os.chmod(temporary, os.stat(path).st_mode & 0o777)
            stream.write(proof)
        os.replace(temporary, path)
    except OSError:
        if created and os.path.exists(temporary):
            os.unlink(temporary)
        raise Stop(_proof_not_saved()) from None


# --- One run -------------------------------------------------------------------


def read_inputs(request: Request) -> dict:
    roles = ROLES[request.operation]
    return {role: read_bounded(role, path) for role, path in zip(roles, request.paths)}


def check_saved(request: Request, checker):
    """Verify a saved proof. The engine is not involved, or even loaded."""
    inputs = read_inputs(request)
    proof = read_bounded("proof", request.proof_in)
    deadline = time.monotonic() + RUN_SECONDS
    try:
        return checker.verify(request.operation, inputs, proof, deadline=deadline)
    except checker.Diagnostic as refusal:
        raise Stop(_as_failure(refusal)) from None


def answer(request: Request, engine, checker) -> tuple:
    """Find an answer, have it verified, and return the verified result and its proof.

    Every call gets a dictionary of its own. If the engine changes the one it was
    given, the checker still reads what was in the files.
    """
    refuse_to_overwrite_an_input(request)
    inputs = read_inputs(request)
    deadline = time.monotonic() + RUN_SECONDS
    try:
        require_same_reading(engine, checker, request.operation, inputs, deadline)
        proof = engine.run(request.operation, dict(inputs), deadline=deadline)
        return checker.verify(request.operation, dict(inputs), proof, deadline=deadline), proof
    except checker.Diagnostic as refusal:
        raise Stop(_as_failure(refusal)) from None
    except engine.Diagnostic as refusal:
        if refusal.exit_status == 2:  # it accepted these bytes a moment ago
            raise Stop(_parser_failure(refusal.role, refusal.line, refusal.column)) from None
        raise Stop(_as_failure(refusal)) from None


def main(argv=None, engine=None, checker=None) -> int:
    """Run the command line. Tests pass stand-ins to reach disagreements on purpose."""
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] in (["-h"], ["--help"]):
        return _deliver(USAGE, 0)
    try:
        request = parse_request(argv)
        if checker is None:
            from aclproof import checker
        if request.proof_in is not None:
            result, proof = check_saved(request, checker), None
        else:
            if engine is None:
                from aclproof import engine
            result, proof = answer(request, engine, checker)
        output = "".join(f"{line}\n" for line in report(result))
        warnings = "".join(f"{c} {r}:{n}:{col} {d}\n" for c, r, n, col, d in result.warnings)
        if request.proof_out is not None:
            save_proof(request.proof_out, proof)
    except Stop as stop:
        _write(sys.stderr, f"{stop.failure}\n{_hint(stop.failure)}")
        return stop.failure.exit_status
    except KeyboardInterrupt:
        return 130
    except Exception:  # a fault in this program must never look like an answer
        _write(sys.stderr, "INTERNAL_ERROR request:1:1 internal error, no answer\n")
        return 3
    _write(sys.stderr, warnings)
    return _deliver(output, result.exit_status)


def _deliver(answer: str, status: int) -> int:
    """Print an answer. Its exit status counts only if the answer got out."""
    if _write(sys.stdout, answer):
        return status
    _write(sys.stderr, "IO_ERROR request:1:1 cannot write answer\n")
    return 2


def _hint(failure: Failure) -> str:
    if failure.code == "USAGE":
        return "hint: python3 -m aclproof --help\n"
    if failure.code == "UNSUPPORTED_PORT":
        token = failure.detail.split()[-1]
        if token[:1].isalpha() and token not in PORT_OPERATORS:
            return "hint: write the port number instead\n"
    return ""


def _write(stream, text: str) -> bool:
    """Write with LF line endings on every platform. Returns whether all of it got out."""
    if stream is None:  # Python's value for an output that was already closed
        return False
    rest = text.encode("ascii", "backslashreplace")
    try:
        stream.flush()
        while rest:
            # An unbuffered output may take only a part. If it is full, it takes
            # nothing and returns None instead of raising an error.
            written = stream.buffer.write(rest)
            if not written:
                raise OSError("output is full")
            rest = rest[written:]
        stream.buffer.flush()
    except OSError:
        _abandon(stream)
        return False
    return True


def _abandon(stream) -> None:
    """Python flushes its outputs again on exit. Let that go nowhere, not fail loudly."""
    try:
        nowhere = os.open(os.devnull, os.O_WRONLY)
        os.dup2(nowhere, stream.fileno())
        os.close(nowhere)
    except OSError:
        pass
