"""Bad-input cases run through the command line, the way a judge would run them.

Each expected diagnostic comes from the written specification (one line on
standard error: CODE role:line:column detail), never from the program's own
output.
"""

import os
import subprocess
import sys
import tempfile
import unittest

from aclproof import checker, engine

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_cli(*args):
    """Run `python -m aclproof` from the repository root and capture everything."""
    return subprocess.run(
        [sys.executable, "-m", "aclproof", *args],
        cwd=REPO_ROOT,
        capture_output=True,
        timeout=30,
    )


class EmptyInput(unittest.TestCase):
    def test_empty_acl_file_is_refused_at_line_1_column_1(self):
        # An empty policy is refused rather than read as "permit all" or
        # "deny all": an applied empty list permits traffic on IOS, so any
        # verdict here would be a guess.
        with tempfile.TemporaryDirectory() as tmp:
            acl = os.path.join(tmp, "empty.acl")
            packet = os.path.join(tmp, "web.packet")
            with open(acl, "wb"):
                pass
            with open(packet, "wb") as f:
                f.write(b"tcp 192.0.2.1 10.0.1.9 443\n")

            result = run_cli("decide", acl, packet)

        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(
            result.stderr, b"EMPTY_ACL acl:1:1 expected at least one decision\n"
        )


class Files(unittest.TestCase):
    """Writes real files and runs the real engine and checker on them."""

    HEADER = b"ip access-list extended WEB\n"
    PACKET = b"tcp 192.0.2.1 10.0.1.9 443\n"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def file(self, name, data):
        path = os.path.join(self.folder, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def assertRefused(self, result, message):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", message))


class SameCountWrongPackets(Files):
    """The ticket asks for 256 addresses and the new list permits 256 addresses.

    One requested address is blocked and one stranger gets in, so the count looks
    right and the change is wrong. Read in file order, line 2 grants the whole
    ticket; the sequence numbers say that line 4 comes first.
    """

    def setUp(self):
        super().setUp()
        self.old = self.file("old", self.HEADER + b"90 deny ip any any\n")
        self.new = self.file("new", self.HEADER + (
            b"20 permit tcp 192.0.2.0 0.0.0.255 host 10.0.1.9 eq 443\n"
            b"90 deny ip any any\n"
            b"10 deny tcp host 192.0.2.117 host 10.0.1.9 eq 443\n"
            b"30 permit tcp host 198.51.100.117 host 10.0.1.9 eq 443\n"
        ))
        self.ticket = self.file("ticket", b"permit tcp 192.0.2.0 0.0.0.255 host 10.0.1.9 eq 443\n")

    def test_both_findings_are_reported_with_the_lines_that_cause_them(self):
        result = run_cli("check", self.old, self.new, self.ticket)
        self.assertEqual((result.returncode, result.stderr), (1, b""))
        self.assertEqual(
            result.stdout.decode().splitlines()[:5],
            [
                "MISSING+UNEXPECTED: part of the ticket was not done, and traffic outside it changed",
                "MISSING: tcp 192.0.2.117 -> 10.0.1.9 port 443",
                "  the ticket says permit, but it is denied by new line 4 (sequence 10)",
                "UNEXPECTED: tcp 198.51.100.117 -> 10.0.1.9 port 443",
                "  not in the ticket: was denied by old line 2 (sequence 90), "
                "now permitted by new line 5 (sequence 30)",
            ],
        )

    def test_the_wrong_list_permits_256_addresses(self):
        # Only these two networks appear in a line that permits port 443. The
        # list permits 255 of the 256 in the first and one in the second.
        with open(self.new, "rb") as f:
            acl = f.read()
        permitted = []
        for network in ("192.0.2", "198.51.100"):
            for last in range(256):
                packet = f"tcp {network}.{last} 10.0.1.9 443".encode()
                inputs = {"acl": acl, "packet": packet}
                verdict = checker.verify("decide", inputs, engine.run("decide", inputs)).verdict
                if verdict == "PERMIT":
                    permitted.append(f"{network}.{last}")
        self.assertEqual(len(permitted), 256)
        self.assertNotIn("192.0.2.117", permitted)
        self.assertIn("198.51.100.117", permitted)

    def test_the_corrected_list_is_exact(self):
        fixed = self.file("fixed", self.HEADER + (
            b"20 permit tcp 192.0.2.0 0.0.0.255 host 10.0.1.9 eq 443\n"
            b"90 deny ip any any\n"
        ))
        result = run_cli("check", self.old, fixed, self.ticket)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertTrue(result.stdout.startswith(b"EXACT: "))

    def test_a_saved_proof_verifies_alone_and_an_altered_one_does_not(self):
        proof = os.path.join(self.folder, "proof")
        files = (self.old, self.new, self.ticket)
        first = run_cli("check", *files, "--proof", proof)
        again = run_cli("verify", "check", *files, proof)
        self.assertEqual((again.returncode, again.stdout), (1, first.stdout))

        with open(proof, "rb") as f:
            honest = f.read()
        self.assertEqual(honest.count(b'"MISSING+UNEXPECTED"'), 1)
        forged = self.file("forged", honest.replace(b'"MISSING+UNEXPECTED"', b'"EXACT"'))
        result = run_cli("verify", "check", *files, forged)
        self.assertEqual((result.returncode, result.stdout), (3, b""))
        self.assertTrue(result.stderr.startswith(b"CHECK_FAILED proof:"))


class OrderOfTheLines(Files):
    """Two lines match the same packet, and the one that runs first decides it."""

    def test_file_order_without_numbers_and_number_order_with_them(self):
        packet = self.file("packet", self.PACKET)
        for body, verdict, line in (
            (b"permit tcp any any\ndeny ip any any\n", "PERMIT", "line 2"),
            (b"deny ip any any\npermit tcp any any\n", "DENY", "line 2"),
            (b"10 permit tcp any any\n20 deny ip any any\n", "PERMIT", "line 2 (sequence 10)"),
            (b"20 permit tcp any any\n10 deny ip any any\n", "DENY", "line 3 (sequence 10)"),
        ):
            with self.subTest(body=body):
                result = run_cli("decide", self.file("acl", self.HEADER + body), packet)
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                self.assertEqual(result.stdout.decode().splitlines(), [
                    f"{verdict}: tcp 192.0.2.1 -> 10.0.1.9 port 443", f"decided by {line}",
                ])


class Blocklist(Files):
    """20 blocked sources, 20 blocked destinations, 20 blocked ports, then permit the rest."""

    def test_61_lines_need_too_many_regions(self):
        # 20 values with gaps between them cut an axis into 41 parts. Outside the blocked sources and
        # destinations, every gap between them has to be divided again by the ports.
        hosts = range(1, 41, 2)
        old = [f"deny ip host 198.51.100.{i} any" for i in hosts]
        old += [f"deny ip any host 10.0.0.{i}" for i in hosts]
        old += [f"deny tcp any any eq {1000 + i}" for i in hosts]
        old.append("permit ip any any")
        self.assertEqual(len(old), 61)
        new = ["deny tcp host 203.0.113.9 any eq 22", *old]
        old, new = (self.file(name, self.HEADER + "\n".join(lines).encode())
                    for name, lines in (("old", old), ("new", new)))
        result = run_cli("diff", old, new)
        self.assertEqual((result.returncode, result.stdout), (3, b""))
        self.assertEqual(result.stderr, b"INDETERMINATE request:1:1 limit leaves exceeded\n")


class FourKindsOfJudgeInput(Files):
    """Empty, malformed, huge and ambiguous files, each refused at the exact byte."""

    def decide(self, acl):
        return run_cli("decide", self.file("acl", acl), self.file("packet", self.PACKET))

    def test_empty(self):
        for acl, place in ((b"", "1:1"), (b"\n\n", "3:1"), (self.HEADER, "2:1"),
                           (self.HEADER + b"remark permit ip any any\n", "3:1")):
            with self.subTest(acl=acl):
                message = f"EMPTY_ACL acl:{place} expected at least one decision\n".encode()
                self.assertRefused(self.decide(acl), message)

    def test_malformed(self):
        for acl, message in (
            (b"\xef\xbb\xbf" + self.HEADER, b"BAD_BYTE acl:1:1 invalid byte 0xEF\n"),
            (b"Extended IP access list WEB\n    10 permit ip any any (3 matches)\n",
             b"SHOW_OUTPUT acl:1:1 expected a configuration block, found display output\n"),
            # "permit tcp any any eq " is 22 bytes, so the port name starts at column 23.
            (self.HEADER + b"permit tcp any any eq https\n",
             b"UNSUPPORTED_PORT acl:2:23 unsupported port token https\n"
             b"hint: write the port number instead\n"),
        ):
            with self.subTest(acl=acl):
                self.assertRefused(self.decide(acl), message)

    def test_huge(self):
        # The header is line 1, so line 4,098 is the first one over 4,096 body lines.
        self.assertRefused(
            self.decide(self.HEADER + b"remark x\n" * 4097),
            b"TOO_MANY_LINES acl:4098:1 body line limit exceeded\n",
        )

    @unittest.skipUnless(os.path.exists("/dev/zero"), "needs an endless file")
    def test_endless(self):
        packet = self.file("packet", self.PACKET)
        self.assertRefused(
            run_cli("decide", "/dev/zero", packet),
            b"INPUT_TOO_LARGE acl:1:1048577 input byte limit exceeded\n",
        )

    def test_ambiguous(self):
        # A half-numbered list has no single order, and a repeated line may be
        # ignored by a router, so neither gets a guess.
        for rules, message in (
            (b"10 permit ip any any\ndeny ip any any\n",
             b"MIXED_SEQUENCE acl:3:1 mixed sequence numbering\n"),
            (b"10 permit ip any any\n20 permit ip any any log\n",
             b"DUPLICATE_ACE acl:3:4 decision first used at 2:4\n"),
        ):
            with self.subTest(rules=rules):
                self.assertRefused(self.decide(self.HEADER + rules), message)


if __name__ == "__main__":
    unittest.main()
