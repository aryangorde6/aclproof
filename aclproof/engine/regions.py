"""Exact first intersection of a half-open box with an ordered policy (§4.5)."""

from bisect import bisect_left, bisect_right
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
        self.boundaries: dict[int, int] = {}
        self.unique_points = len(self.starts.keys) == len(intervals)
        for i, (low, high) in enumerate(intervals):
            check_time(deadline)
            for edge in (low, high):
                self.boundaries[edge] = self.boundaries.get(edge, 0) | (1 << i)
            if low + 1 != high:
                self.unique_points = False

    def balanced_cut(self, interval: Interval, active_count: int, budget: Budget) -> int | None:
        # A sorted run of distinct hosts or ports would otherwise create a
        # linear spine. Cut at the median only if every point between the
        # endpoints is active, so this boundary is already necessary.
        if not self.unique_points or active_count < 2:
            return None
        budget.examine()
        low, high = interval
        keys = self.starts.keys
        first = bisect_left(keys, low)
        if bisect_left(keys, high) - first == active_count:
            return keys[first + active_count // 2]
        return None

    def overlaps(self, low: int, high: int) -> int:
        # [a,b) intersects [low,high) iff a < high and b > low.
        started = self.starts.masks[bisect_left(self.starts.keys, high)]
        ended = self.ends.masks[bisect_right(self.ends.keys, low)]
        return started & ~ended

    def cut_cost(self, edge: int, active_mask: int, budget: Budget) -> tuple[int, int]:
        # Active rules already intersect the parent. A rule [a,b) reaches
        # the low child iff a < edge and the high child iff b > edge (§4.5).
        budget.examine()
        low_mask = active_mask & self.starts.masks[bisect_left(self.starts.keys, edge)]
        high_mask = active_mask & ~self.ends.masks[bisect_right(self.ends.keys, edge)]
        larger_child = max(low_mask.bit_count(), high_mask.bit_count())
        copies = (low_mask & high_mask).bit_count()
        shared = (active_mask & self.boundaries[edge]).bit_count()
        # Minimize the larger child, penalize copies and reward boundaries
        # settled together. For [2,4), [0,4), [4,8), cutting at 4 scores
        # 2 + 0 - 3 = -1. Cutting at 2 copies [0,4) and scores 3 + 1 - 1 = 3.
        # Fewer copies break ties.
        return larger_child + copies - shared, copies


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

    def varying_axes(self) -> int:
        # One restricted interval plus the full domain give at most four
        # endpoints. Count axes that must have multiple restricted intervals.
        return sum(len(axis.boundaries) > 4 for axis in self.axes)

    def resolve(self, root: str, box: Box, budget: Budget) -> Winner | Split:
        # Charge each indexed lookup, then the single winning candidate.
        budget.examine()
        active_mask = self.roots[root]
        for axis, (low, high) in zip(self.axes, box):
            if not active_mask:
                return IMPLICIT
            budget.examine()
            active_mask &= axis.overlaps(low, high)
        if not active_mask:
            return IMPLICIT

        budget.examine()
        i = (active_mask & -active_mask).bit_length() - 1
        # Only split a partial first intersection (§4.5). Equal costs keep
        # the first edge in axis order, then low before high.
        best = None
        best_cost = None
        for k, ((low, high), interval) in enumerate(zip(box, self.boxes[i])):
            for edge in interval:
                if low < edge < high:
                    cost = self.axes[k].cut_cost(edge, active_mask, budget)
                    if best_cost is None or cost < best_cost:
                        best = Split(k, edge)
                        best_cost = cost
        if best is not None:
            k = best.axis
            middle = self.axes[k].balanced_cut(box[k], active_mask.bit_count(), budget)
            return best if middle is None else Split(k, middle)
        rule = self.rules[i]
        return rule.line, rule.seq, rule.action
