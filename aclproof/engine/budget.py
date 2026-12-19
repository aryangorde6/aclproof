"""Account for work across the entire proof, including witness replay (§4.5)."""

from .diagnostics import check_time, expire

MAX_TESTS = 8_000_000
MAX_BYTES = 4_194_304
MAX_LEAVES = 20_000


class Budget:
    def __init__(self, deadline: float):
        self.deadline = deadline
        self.tests = 0
        self.leaves = 0

    def examine(self) -> None:
        check_time(self.deadline)
        if self.tests >= MAX_TESTS:
            expire("comparisons")
        self.tests += 1

    def grow(self, count: int) -> None:
        check_time(self.deadline)
        if self.leaves + count > MAX_LEAVES:
            expire("leaves")
        self.leaves += count
