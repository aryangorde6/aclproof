"""Exact first intersection of a half-open box with an ordered policy (§4.5)."""

from bisect import bisect_left, bisect_right
from collections import Counter
from typing import NamedTuple

from .budget import Budget
from .diagnostics import check_time
from .grammar import Rule
from .point import IMPLICIT, Winner

AXES = ("src", "dst", "dport")
ROOTS = (("TCP", 6), ("UDP", 17), ("ICMP", 1), ("OTHER", 47))
Interval = tuple[int, int]
Box = tuple[Interval, ...]


class Split(NamedTuple):
    axis: int
    cut: int

    def children(self, box: Box) -> tuple[Box, Box]:
        low, high = box[self.axis]
        prefix, suffix = box[:self.axis], box[self.axis + 1:]
        return (prefix + ((low, self.cut),) + suffix,
                prefix + ((self.cut, high),) + suffix)


def domain(protocol: int) -> Box:
    addresses = ((0, 2**32), (0, 2**32))
    if protocol in (6, 17):
        return addresses + ((0, 65536),)
    return addresses


def _bounds(rule: Rule) -> Box:
    ports = (0, 65536) if rule.port_lo is None else (rule.port_lo, rule.port_hi + 1)
    return ((rule.src_lo, rule.src_hi + 1), (rule.dst_lo, rule.dst_hi + 1), ports)


class Prefix:
    """Bit i represents rule i in evaluation order, independent of file order."""

    def __init__(self, values: list[int], deadline: float):
        events: dict[int, int] = {}
        for i, value in enumerate(values):
            check_time(deadline)
            events[value] = events.get(value, 0) | (1 << i)
        self.keys = sorted(events)
        self.masks = [0]
        for key in self.keys:
            check_time(deadline)
            self.masks.append(self.masks[-1] | events[key])


class Axis:
    def __init__(self, intervals: list[Interval], deadline: float):
        self.starts = Prefix([lo for lo, _ in intervals], deadline)
        self.ends = Prefix([hi for _, hi in intervals], deadline)
        self.frequency = Counter()
        self.unique_points = len(self.starts.keys) == len(intervals)
        for low, high in intervals:
            check_time(deadline)
            self.frequency[low] += 1
            self.frequency[high] += 1
            if low + 1 != high:
                self.unique_points = False

    def balanced_cut(self, interval: Interval, active: int, budget: Budget) -> int | None:
        # A sorted run of distinct hosts or ports would otherwise create a
        # linear spine. Cut at the median only if every point between the
        # endpoints is active, so this boundary is already necessary.
        if not self.unique_points or active < 2:
            return None
        budget.examine()
        low, high = interval
        keys = self.starts.keys
        first = bisect_left(keys, low)
        if bisect_left(keys, high) - first == active:
            return keys[first + active // 2]
        return None

    def overlaps(self, low: int, high: int) -> int:
        # [a,b) intersects [low,high) iff a < high and b > low.
        started = self.starts.masks[bisect_left(self.starts.keys, high)]
        ended = self.ends.masks[bisect_right(self.ends.keys, low)]
        return started & ~ended


class Index:
    def __init__(self, rules: tuple[Rule, ...], budget: Budget):
        self.rules = rules
        self.boxes: list[Box] = []
        selectors = {"tcp": 0, "udp": 0, "icmp": 0, "ip": 0}
        for i, rule in enumerate(rules):
            check_time(budget.deadline)
            self.boxes.append(_bounds(rule))
            selectors[rule.selector] |= 1 << i
        self.roots = {root: selectors["ip"] | selectors.get(root.lower(), 0)
                      for root, _ in ROOTS}
        self.axes = [Axis([box[i] for box in self.boxes], budget.deadline)
                     for i in range(3)]

    def resolve(self, root: str, box: Box, budget: Budget) -> Winner | Split:
        # Charge each indexed lookup, then the single winning candidate.
        budget.examine()
        mask = self.roots[root]
        for axis, (low, high) in zip(self.axes, box):
            if not mask:
                return IMPLICIT
            budget.examine()
            mask &= axis.overlaps(low, high)
        if not mask:
            return IMPLICIT

        budget.examine()
        i = (mask & -mask).bit_length() - 1
        # Every earlier rule is disjoint. If the first intersection is
        # partial, prefer an interior boundary shared by many rules.
        best = None
        score = 0
        for k, ((low, high), interval) in enumerate(zip(box, self.boxes[i])):
            for edge in interval:
                if low < edge < high:
                    weight = self.axes[k].frequency[edge]
                    if weight > score:
                        best = Split(k, edge)
                        score = weight
        if best is not None:
            k = best.axis
            middle = self.axes[k].balanced_cut(box[k], mask.bit_count(), budget)
            return best if middle is None else Split(k, middle)
        rule = self.rules[i]
        return rule.line, rule.seq, rule.action
