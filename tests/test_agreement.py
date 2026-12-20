"""Both halves together, on random input with fixed seeds.

The engine and the checker share no code, so each is a test of the other:
they must read every file the same way, broken files included, and the checker
must refuse an altered proof unless it still proves exactly the same answer.
"""

import json
import random
import unittest

from aclproof import checker, engine

TOKENS = (
    "permit deny ip tcp udp icmp any host eq range www log log-input remark gt established echo "
    "0 1 5 80 65535 65536 080 -1 2147483648 10.0.0.1 10.0.0.256 10.0.0 0.0.0.3 0.0.0.2 255.255.255.0 "
    "ip access-list extended show ipv6 ( (3 R1# TCP permit, 10.0.0.1/24"
).split()
ENDINGS = ("\n", "\n", "\r\n", "\n\n", " \n", "\t\n")


def address(r):
    return r.choice(["any", f"host 10.0.0.{r.randrange(8)}", f"10.0.0.{r.randrange(16)} 0.0.0.{r.choice([1, 3, 7])}"])


def decision(r):
    protocol = r.choice(["ip", "tcp", "tcp", "udp", "icmp"])
    text = f"{r.choice(['permit', 'deny'])} {protocol} {address(r)} {address(r)}"
    if protocol in ("tcp", "udp") and r.random() < 0.7:
        low = r.randrange(6)
        text += r.choice([f" eq {low}", f" range {low} {low + r.randrange(1, 5)}"])
    return text


def damaged(r, text):
    """The same line with one token added, replaced, removed or cut short."""
    before = text.split()
    tokens = list(before)
    while tokens == before:  # the new token can be the old one
        tokens = list(before)
        at = r.randrange(len(tokens))
        change = r.randrange(4)
        if change == 0:
            tokens.insert(at, r.choice(TOKENS))
        elif change == 1:
            tokens[at] = r.choice(TOKENS)
        elif change == 2:
            del tokens[at]
        else:
            tokens[at] = tokens[at][:-1]
    return r.choice([" ", " ", "  ", "\t"]).join(tokens)


def policy(rows, ending="\n"):
    return ("ip access-list extended WEB\n" + "".join(row + ending for row in rows)).encode("ascii")


def reading(package, operation, inputs):
    try:
        return package.describe(operation, inputs)
    except package.Diagnostic as refusal:
        return str(refusal), refusal.exit_status


class SameReading(unittest.TestCase):
    def test_both_parsers_agree_on_4000_files_with_one_damaged_line(self):
        r = random.Random(20261219)
        refused = set()
        for number in range(4000):
            rows = [decision(r) for _ in range(r.randrange(1, 5))]
            packet = "tcp 10.0.0.1 10.0.0.2 80"
            if r.random() < 0.2:
                packet = damaged(r, packet)
            else:
                at = r.randrange(len(rows))
                rows[at] = damaged(r, rows[at])
            inputs = {"acl": policy(rows, r.choice(ENDINGS)), "packet": packet.encode("ascii")}
            ours = reading(checker, "decide", inputs)
            self.assertEqual(reading(engine, "decide", inputs), ours, f"input {number}: {inputs}")
            if isinstance(ours[0], str):
                refused.add(ours[0].split()[0])
        # The comparison is worth little if most mistakes end in the same refusal.
        self.assertGreaterEqual(len(refused), 15, sorted(refused))


class AlteredProofs(unittest.TestCase):
    def alter(self, r, proof):
        altered = proof
        while altered == proof:  # two equal records can trade places
            altered = self.alter_once(r, proof)
        return altered

    def alter_once(self, r, proof):
        rows = proof.splitlines(keepends=True)
        at, other = r.randrange(len(rows)), r.randrange(len(rows))
        change = r.randrange(6)
        if change == 0:
            return proof[: r.randrange(len(proof))]
        if change == 1:
            del rows[at]
        elif change == 2:
            rows.insert(other, rows[at])
        elif change == 3:
            rows[at], rows[other] = rows[other], rows[at]
        else:
            record = json.loads(rows[at])
            field = r.randrange(len(record))
            value = record[field]
            if type(value) is int:
                record[field] = value + r.choice([-1, 1])
            else:
                swaps = {"permit": "deny", "deny": "permit", "EXACT": "MISSING", "MISSING": "EXACT", True: False,
                         False: True, "UNCHANGED": "CHANGED", "CHANGED": "UNCHANGED", None: 0}
                record[field] = swaps.get(value, "EXACT")
            rows[at] = json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n"
        return b"".join(rows)

    def claims(self, proof):
        """Everything a proof states outright, leaving out how it cuts the regions."""
        kinds = (b'["root"', b'["split"', b'["leaf"')
        return [row for row in proof.splitlines() if not row.startswith(kinds)]

    def check_altered(self, r, operation, inputs):
        """Try 20 alterations of one honest proof. Return its result and the refusals."""
        proof = engine.run(operation, inputs)
        honest = checker.verify(operation, inputs, proof)
        refused = 0
        for _ in range(20):
            altered = self.alter(r, proof)
            try:
                result = checker.verify(operation, inputs, altered)
            except checker.Diagnostic as refusal:
                self.assertEqual((refusal.code, refusal.exit_status), ("CHECK_FAILED", 3))
                refused += 1
            else:  # for example two nested cuts in the other order: the same regions
                self.assertEqual(result, honest)
                self.assertEqual(self.claims(altered), self.claims(proof))
        return honest, refused

    def test_an_altered_comparison_proof_never_changes_the_answer(self):
        r = random.Random(20261221)
        verdicts, refused = set(), 0
        for _ in range(60):
            old = [decision(r) for _ in range(r.randrange(1, 5))]
            ticket = decision(r)
            new = r.choice([[ticket, *old], [ticket, *old[1:]], old, [*old, ticket], [decision(r), *old]])
            inputs = {"old": policy(old), "new": policy(new), "ticket": ticket.encode("ascii")}
            try:
                checker.describe("check", inputs)
            except checker.Diagnostic as refusal:
                self.assertEqual(refusal.code, "DUPLICATE_ACE")  # the same rule drawn twice
                continue
            honest, count = self.check_altered(r, "check", inputs)
            verdicts.add(honest.verdict)
            refused += count
            del inputs["ticket"]
            honest, count = self.check_altered(r, "diff", inputs)
            verdicts.add(honest.verdict)
            refused += count
        self.assertEqual(
            verdicts,
            {"EXACT", "MISSING", "UNEXPECTED", "MISSING+UNEXPECTED", "UNCHANGED", "CHANGED"},
        )
        self.assertGreater(refused, 1900)

    def test_an_altered_decision_proof_never_changes_the_answer(self):
        r = random.Random(20261222)
        refused = 0
        for _ in range(60):
            rows = list(dict.fromkeys(decision(r) for _ in range(3)))
            packet = f"tcp 10.0.0.{r.randrange(8)} 10.0.0.{r.randrange(8)} {r.randrange(6)}"
            inputs = {"acl": policy(rows), "packet": packet.encode("ascii")}
            try:
                checker.describe("decide", inputs)
            except checker.Diagnostic as refusal:
                self.assertEqual(refusal.code, "DUPLICATE_ACE")  # two spellings of one rule
                continue
            refused += self.check_altered(r, "decide", inputs)[1]
        self.assertGreater(refused, 900)


class LongServiceLists(unittest.TestCase):
    """Lists of 100 lines with many ports, through both halves."""

    TICKET = "permit tcp any host 10.9.9.9 eq 5000"

    def assert_found(self, rows):
        """The right change is EXACT. With the wrong port, both ports are named."""
        for added, verdict, ports in (
            (self.TICKET, "EXACT", []),
            (self.TICKET.replace("5000", "5001"), "MISSING+UNEXPECTED", [5000, 5001]),
        ):
            inputs = {
                "old": policy(rows),
                "new": policy([added, *rows]),
                "ticket": self.TICKET.encode("ascii"),
            }
            result = checker.verify("check", inputs, engine.run("check", inputs))
            self.assertEqual(result.verdict, verdict)
            self.assertEqual([witness[4] for witness in result.witnesses], ports)
            # Cutting every address before any port needs thousands of regions here.
            self.assertLess(result.leaf_count, 1000)

    def test_a_different_port_on_each_line(self):
        clients = [f"permit tcp host 10.0.0.{i} any eq {1000 + i}" for i in range(50)]
        servers = [f"permit tcp any host 10.0.1.{i} eq {2000 + i}" for i in range(50)]
        self.assert_found(clients + servers)

    def test_50_ports_shared_by_100_servers(self):
        self.assert_found(
            [
                f"permit tcp 10.0.{i % 7}.0 0.0.0.255 host 10.1.0.{i} eq {1000 + i % 50}"
                for i in range(100)
            ]
        )


if __name__ == "__main__":
    unittest.main()
