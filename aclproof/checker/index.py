"""Find the first rule that touches a box without scanning the whole list.

Each axis knows, for any interval, the exact set of rules that overlap it. A set
of rules is one integer whose bit N stands for rule N in evaluation order, so
combining axes is a bitwise AND and the first rule is the lowest bit. The sets
are built only from this package's own parse, never from anything in a proof.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable

from .decision import Decision
from .regions import IMPLICIT_DENY, PORT_END, ROOTS, Region, RootClass, Winner, contains


class _Axis:
    """The rules that overlap an interval on one axis. All ends are exclusive."""

    def __init__(self, intervals: list[tuple[int, int]]) -> None:
        self._starts, self._started = _running_sets([low for low, _ in intervals])
        self._ends, self._finished = _running_sets([end for _, end in intervals])

    def overlapping(self, low: int, end: int) -> int:
        """Rules that start before end and have not finished at low.

        Take rule 0 on [0, 5) and rule 1 on [5, 9). The box [0, 5) meets only
        rule 0, because rule 1 starts at 5 and not before it: bisect_left. The box
        [5, 7) meets only rule 1, because rule 0 has finished at 5: bisect_right.
        """
        started = self._started[bisect_left(self._starts, end)]
        finished = self._finished[bisect_right(self._ends, low)]
        return started & ~finished


def _running_sets(edges: list[int]) -> tuple[list[int], list[int]]:
    """Sort the distinct edges. Set K holds the rules at the first K of them."""
    rules_at: dict[int, int] = defaultdict(int)
    for position, edge in enumerate(edges):
        rules_at[edge] |= 1 << position
    ordered = sorted(rules_at)
    sets = [0]
    for edge in ordered:
        sets.append(sets[-1] | rules_at[edge])
    return ordered, sets


class RuleIndex:
    """Answers the §4.5 item 3 question for one access list."""

    def __init__(self, rules: tuple[Decision, ...]) -> None:
        self._rules = rules
        self._src = _Axis([(rule.src_lo, rule.src_hi + 1) for rule in rules])
        self._dst = _Axis([(rule.dst_lo, rule.dst_hi + 1) for rule in rules])
        # A rule without ports has no port restriction, so it spans the axis.
        self._port = _Axis([
            (0, PORT_END) if rule.port_lo is None else (rule.port_lo, rule.port_hi + 1)
            for rule in rules
        ])
        self._selecting = {
            root.name: sum(
                1 << position
                for position, rule in enumerate(rules)
                if rule.selector in ("ip", root.selector)
            )
            for root in ROOTS
        }

    def intersecting(self, root: RootClass, region: Region) -> int:
        """The exact set of rules that share at least one header with region."""
        found = (
            self._selecting[root.name]
            & self._src.overlapping(region.src_lo, region.src_hi)
            & self._dst.overlapping(region.dst_lo, region.dst_hi)
        )
        if root.has_ports:
            found &= self._port.overlapping(region.port_lo, region.port_hi)
        return found

    def winner(
        self, root: RootClass, region: Region, count_comparison: Callable[[], None]
    ) -> Winner | None:
        """The one entry that decides the whole region, or None if there is none.

        The first rule that touches the region must cover all of it. A partial
        first match is refused even when a later rule has the same action.
        """
        count_comparison()  # §4.5: the lookup itself, then the rule examined
        found = self.intersecting(root, region)
        if not found:
            return IMPLICIT_DENY
        count_comparison()
        lowest_bit = found & -found
        rule = self._rules[lowest_bit.bit_length() - 1]
        if not contains(rule, root, region):
            return None
        return Winner(rule.line, rule.seq, rule.action)
