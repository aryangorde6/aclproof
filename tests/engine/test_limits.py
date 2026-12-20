"""§4.5 limits at equality and one over. No machine-speed assertions."""

import json
import unittest
from unittest.mock import patch

from aclproof.engine import Diagnostic, describe, run
from aclproof.engine import budget
from aclproof.engine.parser import Policy, parse
from aclproof.engine.proof import Proof
from aclproof.engine.regions import Axis, Index, Prefix

from .test_decide import HEADER, POINT


def policies(shape):
    """Two 2,000-decision lists. The first 2,000 hosts of 10.0.0.0/16 are distinct."""
    old, new = [HEADER], [HEADER]
    for i in range(2000):
        host = f"10.0.{i // 256}.{i % 256}"
        if shape == "grid":
            old.append(f"permit tcp host {host} any\n".encode())
            new.append(f"permit tcp any host {host}\n".encode())
        else:
            rule = f"tcp host {host} host 192.0.2.1 eq 443\n"
            old.append(("permit " + rule).encode())
            new.append((("deny " if i == 999 else "permit ") + rule).encode())
    return {"old": b"".join(old), "new": b"".join(new)}


class Limits(unittest.TestCase):
    def limit(self, reason, function, *args, **kwargs):
        with self.assertRaises(Diagnostic) as caught:
            function(*args, **kwargs)
        self.assertEqual(str(caught.exception),
                         f"INDETERMINATE request:1:1 limit {reason} exceeded")
        self.assertEqual(caught.exception.exit_status, 3)

    def test_two_thousand_live_rules(self):
        inputs = policies("hosts")
        # Host 999 is 10.0.3.231. Only its TCP/443 grant is revoked.
        inputs["ticket"] = b"deny tcp host 10.0.3.231 host 192.0.2.1 eq 443\n"
        proof = run("check", inputs)
        rows = [json.loads(line) for line in proof.splitlines()]
        leaves = sum(row[0] == "leaf" for row in rows)
        # Four roots, two destination boundaries, two port boundaries
        # and 2,001 host boundaries suffice when the shared cuts come first.
        self.assertLessEqual(leaves, 4 + 2 + 2 + 2001)
        self.assertEqual(rows[-2], ["summary", "EXACT", False, leaves, 0, 0])
        self.assertEqual(sum(row[0] == "split" for row in rows), leaves - 4)
        # The shared axes cost four splits. A balanced partition of
        # 2,000 distinct sources costs at most 11 levels, plus two edges.
        depths = []
        deepest = 0
        for row in rows:
            if row[0] == "root":
                depths.append(0)
            elif row[0] == "split":
                depth = depths.pop() + 1
                depths.extend((depth, depth))
                deepest = max(deepest, depth)
            elif row[0] == "leaf":
                depths.pop()
        self.assertEqual(depths, [])
        self.assertLessEqual(deepest, 4 + 11 + 2)
        self.assertLessEqual(len(proof), 4194304)
        self.assertTrue(all(len(line) <= 512 for line in proof.splitlines()))

    def test_two_thousand_grid_must_stop(self):
        # Each of 2,000 old winners crosses each of 2,000 new winners.
        # Same actions cannot justify collapsing different references.
        self.limit("leaves", run, "diff", policies("grid"))

    def test_frontier_counts_unfinished_leaves(self):
        data = {"old": HEADER + b"deny tcp any any eq 0", "new": HEADER + b"deny ip any any"}
        # One TCP split plus the three untouched roots requires five leaves.
        with patch.object(budget, "MAX_LEAVES", 5):
            self.assertEqual(json.loads(run("diff", data).splitlines()[-2])[3], 5)
        with patch.object(budget, "MAX_LEAVES", 4):
            self.limit("leaves", run, "diff", data)

    def test_final_lf_counts(self):
        # Seven content bytes fit exactly only if the final LF also fits.
        state = budget.Budget(float("inf"))
        proof = Proof(state)
        with patch.object(budget, "MAX_BYTES", len(b'["end"]\n')):
            proof.emit("end")
            self.limit("proof_bytes", proof.emit, "end")
        with patch.object(budget, "MAX_BYTES", len(b'["end"]')):
            self.limit("proof_bytes", Proof(state).emit, "end")
        with patch.object(budget, "MAX_BYTES", 1):
            self.limit("proof_bytes", run, "decide",
                       {"acl": HEADER + b"permit ip any any", "packet": POINT})

    def test_count_selector_misses(self):
        data = {"acl": HEADER + b"deny icmp any any\npermit tcp any any", "packet": POINT}
        with patch.object(budget, "MAX_TESTS", 2):
            self.assertEqual(json.loads(run("decide", data).splitlines()[3])[-1], "permit")
        with patch.object(budget, "MAX_TESTS", 1):
            self.limit("comparisons", run, "decide", data)

    def test_replay_charged(self):
        data = {"old": HEADER + b"deny ip any any", "new": HEADER + b"permit ip any any"}
        # Each policy uses selector + axes + winner. Two 3-axis and two
        # 2-axis roots per list give 2*(5+5+4+4)=36. Replay costs two more.
        with patch.object(budget, "MAX_TESTS", 37):
            self.limit("comparisons", run, "diff", data)
        with patch.object(budget, "MAX_TESTS", 38):
            self.assertEqual(json.loads(run("diff", data).splitlines()[-2])[1], "CHANGED")

    def test_cut_lookup_charged(self):
        data = {"old": HEADER + b"deny tcp any any eq 0", "new": HEADER + b"deny ip any any"}
        # §4.5 counts the index lookup scoring the only interior edge.
        # TCP root: selector + three axes + candidate + that lookup = 6.
        # Children: 10 and 9 (no old winner above zero). Other roots:
        # three old selector misses and 5+4+4 new lookups. No replay.
        with patch.object(budget, "MAX_TESTS", 40):
            self.limit("comparisons", run, "diff", data)
        with patch.object(budget, "MAX_TESTS", 41):
            self.assertEqual(json.loads(run("diff", data).splitlines()[-2])[1], "UNCHANGED")

    def test_ticket_replay_and_median_lookup_charged(self):
        # §4.5 hand check. Both ACLs cost 2*(5+5+4+4) = 36. The ticket
        # costs 5 on TCP and three selector misses. Replaying UDP examines
        # old, new and the ticket once each, for 36+8+3 = 47 tests.
        check = {"old": HEADER + b"deny ip any any", "new": HEADER + b"permit ip any any",
                 "ticket": b"permit tcp any any"}
        # Two active ports require one extra indexed lookup for the median.
        # TCP root costs 5+1 edge+1 median. The split at 1 leaves port 0
        # (10), a split at 2 (5+1), port 1 (10) and the rest (9). Other
        # roots cost 3 selector misses plus 5+4+4, for 7+10+6+10+9+16 = 58.
        diff = {"old": HEADER + b"deny tcp any any eq 0\ndeny tcp any any eq 1",
                "new": HEADER + b"deny ip any any"}
        for op, inputs, cost, verdict in (("check", check, 47, "UNEXPECTED"),
                                          ("diff", diff, 58, "UNCHANGED")):
            with self.subTest(operation=op):
                with patch.object(budget, "MAX_TESTS", cost - 1):
                    self.limit("comparisons", run, op, inputs)
                with patch.object(budget, "MAX_TESTS", cost):
                    self.assertEqual(json.loads(run(op, inputs).splitlines()[-2])[1], verdict)

    def test_production_constants_and_boundaries(self):
        self.assertEqual((budget.MAX_TESTS, budget.MAX_BYTES, budget.MAX_LEAVES),
                         (8000000, 4194304, 20000))
        state = budget.Budget(float("inf"))
        state.tests = 7999999
        state.examine()
        self.limit("comparisons", state.examine)
        state.grow(20000)
        self.limit("leaves", state.grow, 1)
        self.assertEqual((state.tests, state.leaves), (8000000, 20000))

    def test_simultaneous_caps(self):
        state = budget.Budget(10)
        state.leaves = 20000
        state.tests = 8000000
        proof = Proof(state)
        with patch.object(budget, "MAX_BYTES", 1):
            with patch("aclproof.engine.diagnostics.monotonic", return_value=10):
                # §4.5 prefers time at comparison 8,000,001 and also if
                # it expires between the record check and leaf 20,001.
                self.limit("time", state.examine)
                self.limit("time", state.grow, 1)
                self.limit("time", proof.emit, "split", "src", 1)
            with patch("aclproof.engine.diagnostics.monotonic", return_value=9):
                self.limit("proof_bytes", proof.emit, "split", "src", 1)

    def test_expired_before_empty_source(self):
        # An empty stream never enters the physical line loop.
        for call in (describe, run):
            with self.subTest(call=call.__name__):
                self.limit("time", call, "decide", {"acl": b"", "packet": POINT}, deadline=0)

    def test_default_deadline_allows_four_and_a_half_seconds(self):
        data = {"acl": HEADER + b"deny ip any any", "packet": b"47 0.0.0.0 0.0.0.0"}
        start = iter([10])
        # The §4.5 deadline is 15. Protocol 47 hits the explicit IP deny.
        with patch("aclproof.engine.diagnostics.monotonic", new=lambda: next(start, 14.5)):
            proof = run("decide", data)
        self.assertEqual(json.loads(proof.splitlines()[-2]), ["summary", "DENY", None, 0, 0, 0])

    def test_expired_before_release(self):
        data = {"acl": HEADER + b"deny ip any any", "packet": b"47 0.0.0.0 0.0.0.0"}
        description, emit = Policy.description, Proof.emit

        def finish_description(policy):
            nonlocal now
            result = description(policy)
            now = 10
            return result

        def finish_record(proof, *fields):
            nonlocal now
            emit(proof, *fields)
            if fields == ("end",):
                now = 10

        # Move the clock only after construction, independently of how
        # many time checks a particular parse or proof requires.
        with patch("aclproof.engine.diagnostics.monotonic", new=lambda: now):
            now = 9
            with patch.object(Policy, "description", finish_description):
                self.limit("time", describe, "decide", data, deadline=10)
            now = 9
            with patch.object(Proof, "emit", finish_record):
                self.limit("time", run, "decide", data, deadline=10)

    def test_time_passes_during_blank_lines(self):
        data = {"old": b"\n" * 100 + b"bad", "new": HEADER}
        # The default deadline is 10+5. It must expire before the bad header.
        with patch("aclproof.engine.diagnostics.monotonic", side_effect=[10] * 20 + [15]):
            self.limit("time", describe, "diff", data)

    def test_deadline_during_index_scans(self):
        # §4.5 requires checks during scans. Make the deadline pass on
        # the second item and detect any scan that advances past it.
        def expiring(items):
            nonlocal now
            now = 9
            yield items[0]
            now = 10
            yield items[1]
            self.fail("index scan continued after expiry")

        data = {"acl": HEADER + b"deny tcp any any eq 1\ndeny tcp any any eq 2",
                "packet": POINT}
        rules = parse("decide", data, float("inf")).first.rules
        now = 9
        with patch("aclproof.engine.diagnostics.monotonic", new=lambda: now):
            self.limit("time", Index, expiring(rules), budget.Budget(10))
            self.limit("time", Prefix, expiring([1, 2]), 10)

            # The second pass builds masks from sorted endpoint keys.
            now = 9
            with patch("aclproof.engine.regions.sorted", create=True,
                       new=lambda keys: expiring(sorted(keys))):
                self.limit("time", Prefix, [1, 2], 10)

            # With both prefixes ready, the boundary scan still needs
            # its own deadline check.
            starts = Prefix([1, 2], float("inf"))
            ends = Prefix([2, 3], float("inf"))
            now = 10
            with patch("aclproof.engine.regions.Prefix", side_effect=[starts, ends]):
                self.limit("time", Axis, [(1, 2), (2, 3)], 10)

    def test_time_passes_during_tree_construction(self):
        data = {"old": HEADER + b"deny ip any any", "new": HEADER + b"deny ip any any"}
        clock = [0]
        original = Index.resolve

        def resolve(index, *args):
            result = original(index, *args)
            clock[0] = 7
            return result

        with patch("aclproof.engine.diagnostics.monotonic", side_effect=lambda: clock[0]), \
                patch.object(Index, "resolve", resolve):
            self.limit("time", run, "diff", data, deadline=7)
