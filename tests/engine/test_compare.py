"""Certificate examples worked directly from §§4.4–4.5."""

import json
import unittest

from aclproof.engine import Diagnostic, run

from .test_decide import HEADER, bindings


DENY = b"deny ip any any\n"
PERMIT = b"permit ip any any\n"
MAX = 4294967295


def compare(old, new, ticket=None):
    data = {"old": HEADER + old, "new": HEADER + new}
    if ticket is not None:
        data["ticket"] = ticket
    body = run("diff" if ticket is None else "check", data)
    return [json.loads(line) for line in body.splitlines()]


def findings(records):
    return [row[1:] for row in records if row[0] == "witness"]


class Comparisons(unittest.TestCase):
    def test_hand_check_bytes(self):
        # §4.5 hand check for the two writers. UDP is the first outside root.
        data = {"old": HEADER + DENY, "new": HEADER + PERMIT,
                "ticket": b"permit tcp any any\n"}
        expected = (
            b'["header",1,2,"check","WEB","ipv4-unfragmented-v1"]\n'
            + bindings(data) +
            b'["root","TCP"]\n'
            b'["leaf",2,null,"deny",2,null,"permit",true]\n'
            b'["root","UDP"]\n'
            b'["leaf",2,null,"deny",2,null,"permit",false]\n'
            b'["root","ICMP"]\n'
            b'["leaf",2,null,"deny",2,null,"permit",false]\n'
            b'["root","OTHER"]\n'
            b'["leaf",2,null,"deny",2,null,"permit",false]\n'
            b'["witness","UNEXPECTED",17,0,0,0,2,null,"deny","deny",2,null,"permit"]\n'
            b'["summary","UNEXPECTED",false,4,0,1]\n'
            b'["end"]\n'
        )
        self.assertEqual(run("check", data), expected)

    def test_same_action_still_needs_distinct_winners(self):
        rows = compare(b"deny tcp any any eq 0\n", DENY)
        # TCP port zero hits line 2. Every other old decision is implicit.
        self.assertEqual(rows[3:7], [
            ["root", "TCP"], ["split", "dport", 1],
            ["leaf", 2, None, "deny", 2, None, "deny", None],
            ["leaf", 0, None, "deny", 2, None, "deny", None],
        ])
        self.assertEqual(rows[-2], ["summary", "UNCHANGED", None, 5, 0, 0])

    def test_only_other(self):
        first = b"deny tcp any any\ndeny udp any any\ndeny icmp any any\n"
        rows = compare(first, first + PERMIT)
        self.assertEqual(findings(rows), [
            ["OPENED", 47, 0, 0, None, 0, None, "deny", "deny", 5, None, "permit"]])
        self.assertEqual(rows[-2], ["summary", "CHANGED", None, 4, 0, 1])

    def test_first_and_last_corner(self):
        # Each rule touches only one corner of the full TCP root.
        low = b"permit tcp host 0.0.0.0 host 0.0.0.0 eq 0\n"
        high = b"permit tcp host 255.255.255.255 host 255.255.255.255 eq 65535\n"
        rows = compare(low, high)
        self.assertEqual(findings(rows), [
            ["OPENED", 6, MAX, MAX, 65535, 0, None, "deny", "deny", 2, None, "permit"],
            ["CLOSED", 6, 0, 0, 0, 2, None, "permit", "permit", 0, None, "deny"],
        ])

    def test_numeric_minimum_beats_traversal(self):
        # A smaller address takes precedence over a smaller port. Any
        # TCP loss takes precedence over losing the minimum ICMP header.
        old = (b"permit tcp host 0.0.0.2 any eq 0\n"
               b"permit tcp host 0.0.0.1 host 0.0.0.9 eq 65535\n"
               b"permit tcp host 0.0.0.1 host 0.0.0.10 eq 0\n"
               b"permit icmp any any\n")
        self.assertEqual(findings(compare(old, DENY)), [
            ["CLOSED", 6, 1, 9, 65535, 3, None, "permit", "permit", 2, None, "deny"]])

    def test_mixed_findings_and_sequence_locations(self):
        # The ticket covers TCP 4..7. Rule 1 blocks 6, and 8 opens outside.
        new = (b"100 deny ip any any\n2 permit tcp any any range 4 8\n"
               b"1 remark high priority\n1 deny tcp any any eq 6\n")
        rows = compare(DENY, new, b"permit tcp any any range 4 7")
        self.assertEqual(findings(rows), [
            ["MISSING", 6, 0, 0, 6, 2, None, "deny", "permit", 5, 1, "deny"],
            ["UNEXPECTED", 6, 0, 0, 8, 2, None, "deny", "deny", 3, 2, "permit"],
        ])
        self.assertEqual(rows[-2][1:3], ["MISSING+UNEXPECTED", False])

    def test_already_satisfied_regression(self):
        # Both lists change everywhere. Inside the ticket the new permit
        # breaks an existing deny, outside it TCP port 1 is the first drift.
        rows = compare(DENY, PERMIT, b"deny tcp any any eq 0")
        self.assertEqual(rows[-2][1:3], ["MISSING+UNEXPECTED", True])
        self.assertEqual(findings(rows), [
            ["MISSING", 6, 0, 0, 0, 2, None, "deny", "deny", 2, None, "permit"],
            ["UNEXPECTED", 6, 0, 0, 1, 2, None, "deny", "deny", 2, None, "permit"],
        ])

    def test_revocation_and_no_op(self):
        revoke = b"deny udp any any range 1 65535\n"
        for old, already in [(PERMIT, False), (revoke + PERMIT, True)]:
            rows = compare(old, revoke + PERMIT, revoke)
            self.assertEqual(rows[-2][1:3], ["EXACT", already])
            self.assertEqual(findings(rows), [])

    def test_warning_order_and_ticket_only_split(self):
        # Warning columns follow "deny ip any any ", "deny ip " and
        # "permit ip ". Both masks below describe source integers 2..3.
        rows = compare(b"deny ip any any log\n", b"deny ip 0.0.0.3 0.0.0.1 any\n",
                       b"permit ip 0.0.0.3 0.0.0.1 any")
        self.assertEqual(rows[-6:-3], [
            ["warning", "old", 2, 17, "LOGGING_IGNORED", "log", None, None],
            ["warning", "new", 2, 9, "MASKED_ADDRESS", "source", 2, 3],
            ["warning", "ticket", 1, 11, "MASKED_ADDRESS", "source", 2, 3],
        ])
        self.assertEqual(findings(rows), [
            ["MISSING", 6, 2, 0, 0, 2, None, "deny", "permit", 2, None, "deny"]])
        self.assertEqual(rows[-2][1:3], ["MISSING", False])

    def test_invalid_ticket_has_no_proof(self):
        with self.assertRaisesRegex(Diagnostic, "INVALID_TICKET ticket:1:1"):
            compare(DENY, PERMIT, b"10 permit ip any any")
