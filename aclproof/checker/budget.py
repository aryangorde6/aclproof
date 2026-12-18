"""The §4.5 resource caps. Reaching one is INDETERMINATE, never an answer."""

import time

from .diagnostics import exhausted

MAX_SECONDS = 5.0
MAX_PROOF_BYTES = 4_194_304
MAX_LEAVES = 20_000
MAX_COMPARISONS = 8_000_000
COMPARISONS_PER_CLOCK_READ = 4_096


class Budget:
    """What one call may still spend. Time is checked before the other caps."""

    def __init__(self, deadline: float | None) -> None:
        self.deadline = (
            time.monotonic() + MAX_SECONDS if deadline is None else deadline
        )
        self.leaves = 0
        self.comparisons = 0

    def check_time(self) -> None:
        # Time is a whole-run limit, so its role is request (§4.3).
        if time.monotonic() > self.deadline:
            raise exhausted("request", 1, 1, "time")

    def check_proof_size(self, proof: bytes) -> None:
        self.check_time()
        if len(proof) > MAX_PROOF_BYTES:
            line, column = locate(proof, MAX_PROOF_BYTES)
            raise exhausted("proof", line, column, "proof_bytes")

    def open_leaves(self, count: int, proof_line: int) -> None:
        """Count boxes, finished or not, before the tree grows."""
        if self.leaves + count > MAX_LEAVES:
            self.check_time()
            raise exhausted("proof", proof_line, 1, "leaves")
        self.leaves += count

    def compare(self, proof_line: int) -> None:
        """Count one rule tested against one region or point."""
        if self.comparisons >= MAX_COMPARISONS:
            self.check_time()
            raise exhausted("proof", proof_line, 1, "comparisons")
        self.comparisons += 1
        if self.comparisons % COMPARISONS_PER_CLOCK_READ == 0:
            self.check_time()


def locate(data: bytes, offset: int) -> tuple[int, int]:
    """Physical line and byte column of data[offset], splitting on LF only."""
    line = data.count(b"\n", 0, offset) + 1
    column = offset - data.rfind(b"\n", 0, offset)
    return line, column
