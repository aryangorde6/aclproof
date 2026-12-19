"""Black-box assertions shared by the hostile CLI tests."""

import json
import re
import subprocess
import sys
import tempfile
import unittest
from ipaddress import IPv4Address
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROLES = {"decide": ("acl", "packet"), "diff": ("old", "new"),
         "check": ("old", "new", "ticket")}
HEADER = "ip access-list extended EDGE\n"
PACKET = "tcp 0.0.0.0 0.0.0.0 80"


def acl(*lines):
    return HEADER + "\n".join(lines) + "\n"


BLOCK = acl("deny ip any any")
ALLOW = acl("permit ip any any")
DENY = (2, None, "deny")
PERMIT = (2, None, "permit")
IMPLICIT = (0, None, "deny")


def witness(kind, packet, old, new, expected=None):
    # Outside a ticket, and everywhere on diff, old is the expected action.
    return ["witness", kind, *packet, *old, expected or old[2], *new]


class CliCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.output = self.folder / "result.proof"

    def invoke(self, op, inputs, proof=None):
        # Multiple calls in one test must never share a published result.
        self.output.unlink(missing_ok=True)
        args = [op]
        for role, data in zip(ROLES[op], inputs, strict=True):
            path = self.folder / role
            path.write_bytes(data if isinstance(data, bytes) else data.encode("ascii"))
            args.append(str(path))
        if proof is not None:
            candidate = self.folder / "candidate.proof"
            candidate.write_bytes(proof)
            args = ["verify", *args, str(candidate)]
        elif op != "decide":
            args.extend(["--proof", str(self.output)])
        return subprocess.run([sys.executable, "-m", "aclproof", *args], cwd=ROOT,
                              capture_output=True, timeout=7)

    def refuse(self, op, inputs, diagnostic, proof=None):
        result = self.invoke(op, inputs, proof)
        first, lf, rest = result.stderr.partition(b"\n")
        self.assertEqual((result.returncode, result.stdout, first + lf),
                         (2 if proof is None else 3, b"", (diagnostic + "\n").encode()))
        self.assertRegex(rest, rb"\A(?:hint: [^\r\n]*\n)?\Z")
        if proof is None:
            self.assertFalse(self.output.exists(), "published proof for refused input")

    def success(self, op, inputs, verdict, warnings, proof):
        result = self.invoke(op, inputs, proof)
        status = 0 if verdict in ("DENY", "PERMIT", "UNCHANGED", "EXACT") else 1
        self.assertEqual(result.returncode, status, result.stderr)
        self.assertEqual(result.stderr, "".join(w + "\n" for w in warnings).encode())
        lines = result.stdout.decode("ascii").splitlines()
        self.assertTrue(lines and lines[0].startswith(verdict + ":"), lines)
        return lines

    def assert_packet(self, line, packet):
        proto, src, dst, port = packet
        label = {6: "tcp", 17: "udp", 1: "icmp"}.get(proto, "other")
        # The spelling of numeric protocols in human-readable output is unspecified.
        prefix, sep, suffix = line.partition(f"{IPv4Address(src)} -> {IPv4Address(dst)}")
        self.assertTrue(sep, line)
        self.assertRegex(prefix.lower(), rf"\b({label}|{proto})\b")
        self.assertEqual(re.findall(r"\bport (\d+)\b", suffix),
                         [] if port is None else [str(port)])

    def decide(self, policy, packet=PACKET, verdict="DENY", proof=None):
        proto, src, dst, *port = packet.split()
        number = int(proto) if proto.isdigit() else {"tcp": 6, "udp": 17, "icmp": 1}[proto]
        point = (number, int(IPv4Address(src)), int(IPv4Address(dst)),
                 int(port[0]) if port else None)
        lines = self.success("decide", (policy, packet), verdict, (), proof)
        self.assert_packet(lines[0], point)

    def compare(self, inputs, verdict, *findings, already=None, warnings=(), proof=None):
        op = "diff" if len(inputs) == 2 else "check"
        lines = self.success(op, inputs, verdict, warnings, proof)
        # The first line is the verdict, even when it shares a category's name.
        shown = [(i, line.split(":")[0]) for i, line in enumerate(lines[1:], 1)
                 if line.startswith(("OPENED:", "CLOSED:", "MISSING:", "UNEXPECTED:"))]
        self.assertEqual([kind for _, kind in shown], [w[1] for w in findings], lines)
        for (i, _), w in zip(shown, findings):
            self.assert_packet(lines[i], w[2:6])
            self.assertTrue(i + 1 < len(lines) and lines[i + 1][:1].isspace(), lines)
            # §4.5(4): inside the ticket, it decides the expected action.
            # Both ACL references are mandatory in the witness record below.
            deciding = (w[10],) if w[1] == "MISSING" else (w[6], w[10])
            for number in deciding:
                if number:  # Implicit deny has no physical line.
                    self.assertRegex(lines[i + 1], rf"(?<!\d){number}(?!\d)")
        if proof is None:
            # Exact references, sequences, numeric protocols and flags are on the wire.
            records = [json.loads(line) for line in self.output.read_bytes().splitlines()]
            self.assertEqual([r for r in records if r[0] == "witness"], list(findings))
            summary, end = records[-2:]
            self.assertEqual(summary[:2], ["summary", verdict])
            self.assertIs(summary[2], already)
            self.assertEqual(summary[4:], [len(warnings), len(findings)])
            self.assertEqual(end, ["end"])
