"""Whole proofs: honest ones against brute force, then altered ones."""

import json
import random
from hashlib import sha256
from itertools import product

from aclproof.checker import describe, verify
from tests.checker.naive_producer import as_json, produce
from tests.checker.support import HEADER, CheckerTestCase

PROTOCOLS = ((6, "tcp"), (17, "udp"), (1, "icmp"), (47, None))
ADDRESSES = ("any", "host 10.0.0.1", "10.0.0.0 0.0.0.3", "10.0.0.2 0.0.0.1",
             "128.0.0.0 127.255.255.255", "host 255.255.255.255", "host 0.0.0.0")
PORTS = ("", " eq 0", " eq 80", " range 79 81", " range 80 65535", " eq 65535")


def encode(records):
    return "".join(record + "\n" for record in records).encode("ascii")


def random_decision(chance):
    selector = chance.choice(("ip", "tcp", "tcp", "udp", "icmp"))
    ports = chance.choice(PORTS) if selector in ("tcp", "udp") else ""
    return (
        f"{chance.choice(('permit', 'deny'))} {selector} "
        f"{chance.choice(ADDRESSES)} {chance.choice(ADDRESSES)}{ports}"
    )


def random_acl(chance):
    rules = dict.fromkeys(random_decision(chance) for _ in range(chance.randint(1, 5)))
    return HEADER + "\n".join(rules).encode() + b"\n"


def brute_force(described, operation):
    """Evaluate one header from every cell that the rule edges can create.

    Decisions cannot change inside a cell, so this covers all headers. Returns
    the least offending header per category and the already-satisfied flag.
    """
    old, new = described[0][3], described[1][3]
    ticket = None
    if operation == "check":
        entry = described[2]
        ticket = (entry[2], entry[3], None, *entry[4:12])
    rows = [*old, *new] + ([ticket] if ticket else [])

    def edges(low_column, end):
        values = {0} | {row[low_column] for row in rows if row[low_column] is not None}
        values |= {row[low_column + 1] + 1 for row in rows if row[low_column] is not None}
        return sorted(value for value in values if value < end)

    def matches(row, name, src, dst, port):
        return (
            row[4] in ("ip", name)
            and row[5] <= src <= row[6]
            and row[7] <= dst <= row[8]
            and (row[9] is None or row[9] <= port <= row[10])
        )

    def action(decisions, *header):
        return next((row[3] for row in decisions if matches(row, *header)), "deny")

    least, satisfied = {}, None if ticket is None else True
    for protocol, name in PROTOCOLS:
        ports = edges(9, 65536) if name in ("tcp", "udp") else [None]
        for src, dst, port in product(edges(5, 2**32), edges(7, 2**32), ports):
            header = (name, src, dst, port)
            before, after = action(old, *header), action(new, *header)
            if ticket is not None and matches(ticket, *header):
                satisfied = satisfied and before == ticket[3]
                category = None if after == ticket[3] else "MISSING"
            elif before == after:
                category = None
            elif operation == "check":
                category = "UNEXPECTED"
            else:
                category = "OPENED" if after == "permit" else "CLOSED"
            if category:
                # Loops run in witness order, so the first one found is least.
                least.setdefault(category, (protocol, src, dst, port))
    return least, satisfied


class HonestProofTest(CheckerTestCase):
    def test_random_policies_agree_with_brute_force(self):
        chance = random.Random(2026)
        verdicts = set()
        tried = 0
        while tried < 120:
            operation = chance.choice(("diff", "check"))
            inputs = {"old": random_acl(chance), "new": random_acl(chance)}
            if chance.random() < 0.3:
                inputs["new"] = inputs["old"]
            if operation == "check":
                inputs["ticket"] = random_decision(chance).encode()
            try:
                described = describe(operation, inputs)
            except Exception as refused:
                # Two spellings of one address can repeat a decision.
                self.assertEqual(refused.code, "DUPLICATE_ACE")
                continue
            tried += 1
            # A random axis order gives many different sound partitions.
            proof = encode(
                produce(operation, inputs, lambda: chance.sample(range(3), 3))
            )
            result = verify(operation, inputs, proof)
            least, satisfied = brute_force(described, operation)
            found = {witness[0]: witness[1:5] for witness in result.witnesses}
            self.assertEqual(found, least, inputs)
            self.assertIs(result.already_satisfied, satisfied)
            verdicts.add(result.verdict)
        self.assertEqual(
            verdicts,
            {"CHANGED", "UNCHANGED", "EXACT", "MISSING", "UNEXPECTED",
             "MISSING+UNEXPECTED"},
        )


class AlteredProofTest(CheckerTestCase):
    """No single alteration of a valid proof may still be accepted."""

    # The proof has splits on all three axes, two warnings and two witnesses.
    operation = "check"
    inputs = {
        "old": HEADER + b"10 permit tcp 10.0.0.0 0.0.0.3 any eq 22 log\n20 deny ip any any\n",
        "new": HEADER + b"10 permit tcp any host 10.0.0.9 eq 80\n20 deny ip any any\n",
        "ticket": b"permit tcp 10.0.0.1 0.0.0.3 host 10.0.0.9 range 80 81\n",
    }

    def valid_records(self):
        return produce(self.operation, self.inputs)

    def setUp(self):
        self.records = self.valid_records()
        verify(self.operation, self.inputs, encode(self.records))

    def assert_refused(self, records):
        if records == self.records:
            return  # two equal neighbours were swapped
        found = self.refusal(verify, self.operation, self.inputs, encode(records))
        self.assertEqual((found.code, found.exit_status), ("CHECK_FAILED", 3))

    def test_the_proof_exercises_every_record_kind(self):
        kinds = {json.loads(record)[0] for record in self.records}
        self.assertEqual(
            kinds,
            {"header", "input", "root", "split", "leaf", "warning", "witness",
             "summary", "end"},
        )
        axes = {json.loads(record)[1] for record in self.records if "split" in record}
        self.assertEqual(axes, {"src", "dst", "dport"})

    def test_removed_repeated_or_swapped_records(self):
        records = self.records
        for at in range(len(records)):
            with self.subTest(record=records[at], line=at + 1):
                self.assert_refused(records[:at] + records[at + 1 :])
                self.assert_refused(records[:at] + [records[at]] + records[at:])
                swapped = records[at : at + 2][::-1]
                self.assert_refused(records[:at] + swapped + records[at + 2 :])

    def test_every_field_changed(self):
        others = {"permit": "deny", "deny": "permit", "src": "dst", "dst": "src",
                  "dport": "src", "MISSING": "UNEXPECTED", "UNEXPECTED": "MISSING"}
        for at, record in enumerate(self.records):
            fields = json.loads(record)
            for position, value in enumerate(fields):
                if value is None:
                    changes = [0, 1]
                elif isinstance(value, bool):
                    changes = [not value, None, int(value)]
                elif isinstance(value, int):
                    changes = [value + 1, max(value - 1, 0), 0, None, str(value)]
                else:
                    changes = [others.get(value, value + "x"), "", None]
                for change in changes:
                    if change == value and type(change) is type(value):
                        continue
                    altered = list(fields)
                    altered[position] = change
                    with self.subTest(record=record, altered=altered):
                        self.assert_refused(
                            self.records[:at] + [as_json(*altered)] + self.records[at + 1 :]
                        )

    def test_every_truncation(self):
        proof = encode(self.records)
        for length in range(len(proof)):
            found = self.refusal(verify, self.operation, self.inputs, proof[:length])
            at_boundary = length == 0 or proof[length - 1 : length] == b"\n"
            reason = "coverage" if at_boundary else "format"
            line = proof.count(b"\n", 0, length) + 1
            self.assertEqual(
                str(found), f"CHECK_FAILED proof:{line}:1 verification failed {reason}"
            )


class AlteredDiffProofTest(AlteredProofTest):
    """The same for `diff`, which has no ticket and its own two findings."""

    operation = "diff"
    inputs = {role: AlteredProofTest.inputs[role] for role in ("old", "new")}


class AlteredDecideProofTest(AlteredProofTest):
    """The same for `decide`, whose proof is one point and no regions."""

    operation = "decide"
    inputs = {
        "acl": HEADER + b"10 permit tcp 10.0.0.1 0.0.0.3 any eq 22 log\n20 deny ip any any\n",
        "packet": b"tcp 10.0.0.2 10.0.0.9 22\n",
    }

    def valid_records(self):
        """Written by hand from §4.4, because the test producer has no `decide`."""
        sizes = [(role, len(data), sha256(data).hexdigest()) for role, data in self.inputs.items()]
        return [
            as_json("header", 1, 2, "decide", "WEB", "ipv4-unfragmented-v1"),
            *(as_json("input", *size) for size in sizes),
            as_json("point", 6, 0x0A000002, 0x0A000009, 22, 2, 10, "permit"),
            as_json("warning", "acl", 2, 15, "MASKED_ADDRESS", "source", 0x0A000000, 0x0A000003),
            as_json("warning", "acl", 2, 42, "LOGGING_IGNORED", "log", None, None),
            as_json("summary", "PERMIT", None, 0, 2, 0),
            as_json("end"),
        ]

    def test_the_proof_exercises_every_record_kind(self):
        kinds = {json.loads(record)[0] for record in self.records}
        self.assertEqual(kinds, {"header", "input", "point", "warning", "summary", "end"})
