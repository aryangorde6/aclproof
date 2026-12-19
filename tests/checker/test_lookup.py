"""The indexed lookup against an exhaustive scan on a small domain (§4.5).

Two references are used. PacketSets lists every packet of a three-value domain
and shares no interval arithmetic with the checker. scan_winner is the plain
ordered scan of every rule.
"""

import random
import unittest
from itertools import product

from aclproof.checker.decision import Decision
from aclproof.checker.index import RuleIndex
from aclproof.checker.regions import (
    ADDRESS_END,
    IMPLICIT_DENY,
    PORT_END,
    ROOTS,
    Region,
    Winner,
    contains,
    intersects,
)

SIZE = 3
# Every non-empty inclusive interval of the values 0, 1 and 2: six of them.
INTERVALS = [(low, high) for low in range(SIZE) for high in range(low, SIZE)]
SELECTORS = {"ip": ("TCP", "UDP", "ICMP", "OTHER"), "tcp": ("TCP",),
             "udp": ("UDP",), "icmp": ("ICMP",)}


def no_count():
    pass


def scan_winner(rules, root, region):
    """The reference: look at every rule in order until one touches the region."""
    for rule in rules:
        if intersects(rule, root, region):
            if contains(rule, root, region):
                return Winner(rule.line, rule.seq, rule.action)
            return None
    return IMPLICIT_DENY


def make_rule(line, selector, src, dst, ports, action="permit"):
    return Decision(line, 1, None, action, selector, *src, *dst, *ports)


class SmallDomain:
    """All rules and regions over three values per axis.

    base shifts the values: 0 puts them at the start of each axis, and top puts
    them at its very end, where the half-open end is 2**32 or 2**16.
    """

    def __init__(self, top):
        self.address = ADDRESS_END - SIZE if top else 0
        self.port = PORT_END - SIZE if top else 0

    def rules(self):
        """Yield (rule, packets) for all 6*6*6*2 + 6*6*2 = 504 rules."""
        line = 1
        for selector, src, dst in product(SELECTORS, INTERVALS, INTERVALS):
            has_ports = selector in ("tcp", "udp")
            for ports in INTERVALS if has_ports else [None]:
                line += 1
                rule = make_rule(
                    line,
                    selector,
                    self.shift(src, self.address),
                    self.shift(dst, self.address),
                    self.shift(ports, self.port) if has_ports else (None, None),
                )
                yield rule, packets(SELECTORS[selector], src, dst, ports)

    def regions(self):
        """Yield (root, region, packets) for all 504 boxes."""
        for root, src, dst in product(ROOTS, INTERVALS, INTERVALS):
            for ports in INTERVALS if root.has_ports else [None]:
                bounds = [self.shift(src, self.address), self.shift(dst, self.address)]
                flat = [edge for low, high in bounds for edge in (low, high + 1)]
                if root.has_ports:
                    low, high = self.shift(ports, self.port)
                    flat += [low, high + 1]
                else:
                    flat += [None, None]
                yield root, Region(*flat), packets((root.name,), src, dst, ports)

    @staticmethod
    def shift(interval, base):
        return interval[0] + base, interval[1] + base


def packets(classes, src, dst, ports):
    """List the headers themselves. No port restriction means every port."""
    found = set()
    for name in classes:
        if name in ("TCP", "UDP"):
            low, high = ports or (0, SIZE - 1)
            choices = range(low, high + 1)
        else:
            choices = [None]
        found.update(
            product([name], range(src[0], src[1] + 1), range(dst[0], dst[1] + 1), choices)
        )
    return frozenset(found)


class ExhaustiveLookupTest(unittest.TestCase):
    def test_every_rule_against_every_region(self):
        # Equal candidate sets give the right first rule for every list order.
        for top in (False, True):
            domain = SmallDomain(top)
            rules = list(domain.rules())
            regions = list(domain.regions())
            self.assertEqual((len(rules), len(regions)), (504, 504))
            index = RuleIndex(tuple(rule for rule, _ in rules))
            for root, region, inside in regions:
                expected = 0
                for position, (rule, matched) in enumerate(rules):
                    touches = not matched.isdisjoint(inside)
                    expected |= touches << position
                    if intersects(rule, root, region) != touches:
                        self.fail(f"scan: {rule} {root.name} {region}")
                    if contains(rule, root, region) != (inside <= matched):
                        self.fail(f"contains: {rule} {root.name} {region}")
                if index.intersecting(root, region) != expected:
                    self.fail(f"index: {root.name} {region}")

    def test_every_pair_of_rules_on_each_axis(self):
        # Short lists leave gaps between known endpoints, which the complete
        # list above never does.
        whole = (0, SIZE - 1)
        root = ROOTS[0]
        for axis, first, second in product(range(3), INTERVALS, INTERVALS):
            rules = []
            for line, interval in ((2, first), (3, second)):
                bounds = [whole, whole, whole]
                bounds[axis] = interval
                rules.append(make_rule(line, "tcp", *bounds))
            index = RuleIndex(tuple(rules))
            for low, high in INTERVALS:
                edges = [0, SIZE, 0, SIZE, 0, SIZE]
                edges[2 * axis], edges[2 * axis + 1] = low, high + 1
                region = Region(*edges)
                self.assertEqual(
                    index.winner(root, region, no_count),
                    scan_winner(rules, root, region),
                    (axis, first, second, region),
                )


class LookupTest(unittest.TestCase):
    def test_random_lists_at_rule_boundaries(self):
        # Boxes whose edges are rule edges or one off are where a lookup slips.
        chance = random.Random(4095)
        outcomes = set()
        for _ in range(60):
            rules = tuple(random_rule(chance, line) for line in range(2, 22))
            index = RuleIndex(rules)
            addresses = edges_near(
                [edge for rule in rules for edge in rule[5:9]], ADDRESS_END
            )
            ports = edges_near([edge for rule in rules for edge in rule[9:11]], PORT_END)
            for _ in range(200):
                root = chance.choice(ROOTS)
                src = sorted(chance.sample(addresses, 2))
                dst = sorted(chance.sample(addresses, 2))
                port = sorted(chance.sample(ports, 2)) if root.has_ports else (None,) * 2
                region = Region(*src, *dst, *port)
                expected = scan_winner(rules, root, region)
                self.assertEqual(index.winner(root, region, no_count), expected)
                outcomes.add(expected if expected in (None, IMPLICIT_DENY) else "rule")
        # The comparison means nothing unless every kind of outcome came up.
        self.assertEqual(outcomes, {None, IMPLICIT_DENY, "rule"})

    def test_rule_that_covers_only_the_far_edge(self):
        whole = (0, ADDRESS_END - 1)
        last = (ADDRESS_END - 1, ADDRESS_END - 1)
        every_port = (0, PORT_END - 1)
        region = Region(0, ADDRESS_END, 0, ADDRESS_END, 0, PORT_END)
        for src, dst, ports in (
            (last, whole, every_port),
            (whole, last, every_port),
            (whole, whole, (PORT_END - 1, PORT_END - 1)),
        ):
            rules = (
                make_rule(2, "tcp", src, dst, ports),
                make_rule(3, "ip", whole, whole, (None, None)),
            )
            self.assertEqual(RuleIndex(rules).intersecting(ROOTS[0], region), 0b11)
            self.assertIsNone(RuleIndex(rules).winner(ROOTS[0], region, no_count))

    def test_every_position_of_the_longest_list(self):
        # Each rule takes one address, so rule N is the only one that matches N.
        rules = tuple(
            make_rule(line, "tcp", (line, line), (0, 0), (0, 0)) for line in range(4096)
        )
        index = RuleIndex(rules)
        for address in range(4096):
            region = Region(address, address + 1, 0, 1, 0, 1)
            self.assertEqual(index.intersecting(ROOTS[0], region), 1 << address)
            self.assertEqual(index.winner(ROOTS[0], region, no_count).line, address)

    def test_counts_one_lookup_and_one_examined_rule(self):
        rules = tuple(
            make_rule(line, "tcp", (line, line), (0, 0), (0, 0)) for line in range(2, 102)
        )
        for address, expected in ((101, 2), (500, 1)):
            counted = []
            region = Region(address, address + 1, 0, 1, 0, 1)
            RuleIndex(rules).winner(ROOTS[0], region, lambda: counted.append(1))
            self.assertEqual(len(counted), expected)


def random_rule(chance, line):
    selector = chance.choice(tuple(SELECTORS))
    bounds = []
    for _ in range(2):
        wildcard = 2 ** chance.choice((0, 0, 8, 16, 32)) - 1
        low = chance.randrange(ADDRESS_END) & ~wildcard
        bounds.append((low, low + wildcard))
    ports = (None, None)
    if selector in ("tcp", "udp"):
        ports = chance.choice(((0, PORT_END - 1), (80, 80), (79, 81), (443, 65535)))
    return make_rule(line, selector, *bounds, ports, chance.choice(("permit", "deny")))


def edges_near(values, end):
    near = {value + step for value in values if value is not None for step in (-1, 0, 1, 2)}
    return sorted({0, end} | {value for value in near if 0 <= value <= end})
