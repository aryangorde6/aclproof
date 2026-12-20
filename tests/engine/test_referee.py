"""Finite oracle with explicit sets, independent of the engine parser and geometry.

Every rule and ticket constrains both addresses to 0..7. Addresses outside
can only be implicit deny in both lists. Explicit port clauses lie in 0..3,
so 4 represents every port from 4 through 65535. Testing 8*8*(5+5+1+1)
points is exhaustive for each generated pair, including its least findings.
"""

import itertools
import json
import random
import unittest
from dataclasses import dataclass

from aclproof.engine import run

ROOTS = (("TCP", 6), ("UDP", 17), ("ICMP", 1), ("OTHER", 47))
NUMBERS = {"tcp": {6}, "udp": {17}, "icmp": {1}, "ip": {6, 17, 1, 47}}
HEADER = "ip access-list extended Tiny\n"


@dataclass(frozen=True)
class Entry:
    action: str
    selector: str
    src: range
    dst: range
    ports: range | None

    def accepts(self, header):
        proto, src, dst, port = header
        return (proto in NUMBERS[self.selector] and src in self.src and dst in self.dst
                and (self.ports is None or port in self.ports))

    def text(self):
        def address(values):
            if len(values) == 1:
                return f"host 0.0.0.{values.start}"
            return f"0.0.0.{values.start} 0.0.0.{len(values) - 1}"

        body = f"{self.action} {self.selector} {address(self.src)} {address(self.dst)}"
        if self.ports is None:
            return body
        if len(self.ports) == 1:
            return body + f" eq {self.ports.start}"
        return body + f" range {self.ports.start} {self.ports[-1]}"


def entry(rng):
    def block():
        width = rng.choice((1, 2, 4, 8))
        first = rng.randrange(0, 8, width)
        return range(first, first + width)

    selector = rng.choice(tuple(NUMBERS))
    ports = None
    if selector in ("tcp", "udp") and rng.randrange(3):
        start = rng.randrange(4)
        ports = range(start, rng.randrange(start + 1, 5))
    return Entry(rng.choice(("permit", "deny")), selector, block(), block(), ports)


def numbered(rng, ordered):
    rules = {item: 10 * (i + 1) for i, item in enumerate(ordered)}
    physical = list(rules)
    rng.shuffle(physical)
    text = HEADER + "".join(f"{rules[item]} {item.text()}\n" for item in physical)
    return text.encode(), [(item, (physical.index(item) + 2, seq, item.action))
                           for item, seq in rules.items()]


def policy(rng):
    rules = {}
    while len(rules) < 8:
        rules[entry(rng)] = None
    return numbered(rng, rules)


def services(rng, ports):
    # All networks on each side contain the same randomly chosen host.
    def subnet(host):
        width = rng.choice((1, 2, 4, 8))
        start = host - host % width
        return range(start, start + width)

    src, dst = rng.randrange(8), rng.randrange(8)
    rules = {}
    for port in ports:
        action = rng.choice(("permit", "deny"))
        rules[Entry(action, "tcp", subnet(src), subnet(dst), range(port, port + 1))] = None
    ordered = sorted(rules, key=lambda item: len(item.src) * len(item.dst))
    return numbered(rng, ordered)


def first(rules, header):
    for item, result in rules:
        if item.accepts(header):
            return result
    return 0, None, "deny"


def enumerate_points(old, new, ticket):
    # Iteration order is exactly §4.5 item 5. Retain the first point for
    # each finding and count the points attributed to each winning pair.
    already = True if ticket else None
    points = {}
    witnesses = {}
    for _, proto in ROOTS:
        ports = range(5) if proto in (6, 17) else (None,)
        for header in itertools.product([proto], range(8), range(8), ports):
            before = first(old, header)
            after = first(new, header)
            inside = ticket.accepts(header) if ticket else None
            points[header] = [*before, *after, inside]
            expected = ticket.action if inside else before[2]
            if inside and before[2] != expected:
                already = False
            if expected == after[2]:
                continue
            if ticket:
                label = "MISSING" if inside else "UNEXPECTED"
            else:
                label = "OPENED" if after[2] == "permit" else "CLOSED"
            witnesses.setdefault(label, ["witness", label, *header, *before, expected, *after])
    order = ("MISSING", "UNEXPECTED") if ticket else ("OPENED", "CLOSED")
    labels = [key for key in order if key in witnesses]
    if ticket:
        verdict = "+".join(labels) or "EXACT"
    else:
        verdict = "CHANGED" if labels else "UNCHANGED"
    return points, [witnesses[key] for key in labels], verdict, already


class Referee(unittest.TestCase):
    def check_tree(self, rows, points):
        # Route every enumerated packet down the actual proof. A split on
        # an excluded endpoint is invalid even when a child has no sample.
        count = 0
        for name, proto in ROOTS:
            self.assertEqual(next(rows), ["root", name])
            headers = [p for p in points if p[0] == proto]
            bounds = [(0, 2**32), (0, 2**32)]
            if proto in (6, 17):
                bounds.append((0, 65536))
            stack = [(headers, bounds)]
            while stack:
                batch, box = stack.pop()
                row = next(rows)
                if row[0] == "leaf":
                    count += 1
                    for header in batch:
                        if row[1:] != points[header] or row[-1] is not points[header][-1]:
                            self.fail(f"wrong leaf for {header}: {row} vs {points[header]}")
                    continue
                self.assertEqual(row[0], "split")
                axis = ("src", "dst", "dport").index(row[1])
                cut = row[2]
                low, high = box[axis]
                self.assertTrue(low < cut < high)
                left, right = box.copy(), box.copy()
                left[axis], right[axis] = (low, cut), (cut, high)
                stack.append(([p for p in batch if p[axis + 1] >= cut], right))
                stack.append(([p for p in batch if p[axis + 1] < cut], left))
        return count

    def check_pair(self, pair, left, right, change):
        old, before = left
        new, after = right
        for ticket in (None, change):
            operation = "check" if ticket else "diff"
            with self.subTest(pair=pair, operation=operation):
                inputs = {"old": old, "new": new}
                if ticket:
                    inputs["ticket"] = ticket.text().encode()
                points, witnesses, verdict, already = enumerate_points(before, after, ticket)
                self.assertEqual(len(points), 768)
                body = run(operation, inputs)
                records = iter(map(json.loads, body.splitlines()))
                self.assertEqual(next(records), ["header", 1, 2, operation, "Tiny",
                                                 "ipv4-unfragmented-v1"])
                for role in inputs:
                    self.assertEqual(next(records)[:2], ["input", role])
                count = self.check_tree(records, points)
                self.assertEqual(list(records), [
                    *witnesses, ["summary", verdict, already, count, 0, len(witnesses)],
                    ["end"],
                ])

    def test_seeded_differential(self):
        rng = random.Random(431205)
        for i in range(100):
            self.check_pair(i, policy(rng), policy(rng), entry(rng))

    def test_independent_sources_and_servers(self):
        rng = random.Random(605425)

        def single(value):
            return range(value, value + 1)

        for i in range(50):
            # Draw the two policies separately. Each source has its own
            # port choice, while the servers share a port that may overlap.
            sources = [Entry(rng.choice(("permit", "deny")), "tcp",
                             single(src), range(8), single(rng.randrange(4)))
                       for src in rng.sample(range(8), 5)]
            port = single(rng.randrange(4))
            servers = [Entry(rng.choice(("permit", "deny")), "tcp",
                             range(8), single(dst), port)
                       for dst in rng.sample(range(8), 5)]
            left, right = numbered(rng, sources), numbered(rng, servers)
            ticket = rng.choice(sources + servers)
            self.check_pair((i, "sources first"), left, right, ticket)
            self.check_pair((i, "servers first"), right, left, ticket)

    def test_nested_services(self):
        rng = random.Random(59027)
        for i in range(50):
            # Alternate one rule per port and competing rules on each port.
            ports = list(range(4)) * (1 + i % 2)
            left, right = services(rng, ports), services(rng, ports)
            ticket, _ = rng.choice(right[1])
            self.check_pair(i, left, right, ticket)
