"""Thirteen bugs, planted one at a time in a copy of the program.

Twelve go into the engine. For each one this file shows three things: the real
program gives the right answer, the broken engine on its own gives a different
one, and the whole program with the broken engine prints no answer at all,
because the checker refuses the proof. The thirteenth goes into the checker, and a
forged proof shows the difference.

The right answers are worked out by hand from the lists, not copied from a run.
"""

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import NamedTuple

from tests.test_boundary import PACKAGE

HEADER = "ip access-list extended WEB\n"
DENY_ALL = HEADER + "deny ip any any\n"
TO_WEB = "permit tcp 192.0.2.0 0.0.0.255 host 10.0.1.9 eq 443\n"
PACKET = "tcp 192.0.2.1 10.0.1.9 443\n"

# The example from the README: a file-order reader sees nothing wrong with it.
WRONG_CHANGE = {
    "old": HEADER + "90 deny ip any any\n",
    "new": HEADER + "20 " + TO_WEB + "90 deny ip any any\n"
    "10 deny tcp host 192.0.2.117 host 10.0.1.9 eq 443\n"
    "30 permit tcp host 198.51.100.117 host 10.0.1.9 eq 443\n",
    "ticket": TO_WEB,
}

# Prints what the engine would answer if nobody checked it.
ENGINE_ALONE = """
import json, sys
from aclproof import engine
operation, *pairs = sys.argv[1:]
inputs = {role: open(path, "rb").read() for role, path in zip(pairs[::2], pairs[1::2])}
try:
    records = [json.loads(line) for line in engine.run(operation, inputs).splitlines()]
    print([r for r in records if r[0] in ("point", "witness")], records[-2][1:3])
except engine.Diagnostic as refusal:
    print(refusal)
"""


class Bug(NamedTuple):
    name: str
    file: str
    line: str
    broken: str
    operation: str
    inputs: dict
    status: int
    answer: str  # the start of what the real program prints


ENGINE_BUGS = (
    Bug(
        "the last port of a range is left out",
        "engine/point.py", "<= point.port <= rule.port_hi", "<= point.port < rule.port_hi",
        "decide",
        {
            "acl": HEADER + "permit tcp any any range 80 82\n",
            "packet": "tcp 192.0.2.1 10.0.1.9 82\n",
        },
        0, "PERMIT: tcp 192.0.2.1 -> 10.0.1.9 port 82\n",
    ),
    Bug(
        "the wildcard is read the wrong way round",
        "engine/grammar.py", "    low = base & ~mask\n",
        "    mask ^= MAX_ADDRESS\n    low = base & ~mask\n",
        "decide",
        # 0.0.0.7 covers .8 to .15, so .16 is the first address outside.
        {
            "acl": HEADER + "permit ip 172.18.8.8 0.0.0.7 any\n",
            "packet": "tcp 172.18.8.16 10.0.1.9 443\n",
        },
        0, "DENY: tcp 172.18.8.16 ",
    ),
    Bug(
        "`established` is ignored instead of refused",
        "engine/grammar.py", "    ports = _ports(line, selector)\n",
        "    if line.word == 'established':\n        line.take()\n"
        "    ports = _ports(line, selector)\n",
        "decide",
        # "permit tcp any any " is 19 bytes long.
        {"acl": HEADER + "permit tcp any any established\n", "packet": PACKET},
        2, "UNSUPPORTED_KEYWORD acl:2:20 unsupported keyword established\n",
    ),
    Bug(
        "`ip` means only TCP, UDP and ICMP",
        "engine/regions.py", 'selectors["ip"] | selectors.get(root.lower(), 0)',
        'selectors["ip"] * (root != "OTHER") | selectors.get(root.lower(), 0)',
        "check",
        # Only the other 253 protocols change, and the ticket asks for none of them.
        {
            "old": HEADER + "permit tcp any any\npermit udp any any\npermit icmp any any\n",
            "new": HEADER + "permit ip any any\n",
            "ticket": "permit tcp any any\n",
        },
        1, "UNEXPECTED: traffic outside the ticket changed\n"
        "UNEXPECTED: protocol 47 0.0.0.0 -> 0.0.0.0\n",
    ),
    Bug(
        "the last matching line wins",
        "engine/regions.py", "(active_mask & -active_mask).bit_length()",
        "active_mask.bit_length()",
        "check",
        {"old": DENY_ALL, "new": DENY_ALL + TO_WEB, "ticket": TO_WEB},
        1, "MISSING: part of the ticket was not done\n"
        "MISSING: tcp 192.0.2.0 -> 10.0.1.9 port 443\n"
        "  the ticket says permit, but it is denied by new line 2\n",
    ),
    Bug(
        "numbered lines run in file order",
        "engine/parser.py", "        rules.sort(key=lambda rule: rule.seq)\n", "        pass\n",
        "check", WRONG_CHANGE,
        1, "MISSING+UNEXPECTED: ",
    ),
    Bug(
        "a rule inside a comment takes effect",
        "engine/parser.py", "            _remark(line)\n            continue\n",
        "            line.take()\n            if line.word not in ACTIONS:\n                continue\n",
        "decide",
        {"acl": HEADER + "remark permit ip any any\ndeny ip any any\n", "packet": PACKET},
        0, "DENY: tcp 192.0.2.1 -> 10.0.1.9 port 443\ndecided by line 3\n",
    ),
    Bug(
        "a packet that no line matches is permitted",
        "engine/point.py", '(0, None, "deny")', '(0, None, "permit")',
        "decide",
        {"acl": HEADER + "permit udp any any\n", "packet": PACKET},
        0, "DENY: tcp 192.0.2.1 -> 10.0.1.9 port 443\ndecided by the implicit deny ",
    ),
    Bug(
        "a repeated line is accepted",
        "engine/parser.py", "        if key in keys:\n", "        if False:\n",
        "decide",
        {
            "acl": HEADER + "20 deny ip any any\n30 " + TO_WEB + "10 " + TO_WEB,
            "packet": PACKET,
        },
        2, "DUPLICATE_ACE acl:4:4 decision first used at 3:4\n",
    ),
    Bug(
        "the old list overrules the ticket",
        "engine/comparison.py", "        if inside:\n            expected = self.ticket.action\n",
        "        if inside and old[0] == 0:\n            expected = self.ticket.action\n",
        "check",
        {"old": DENY_ALL, "new": DENY_ALL, "ticket": TO_WEB},
        1, "MISSING: part of the ticket was not done\n",
    ),
    Bug(
        "only the first kind of mistake is reported",
        "engine/comparison.py", "return tuple(key for key in order if key in self.least)",
        "return tuple(key for key in order if key in self.least)[:1]",
        "check", WRONG_CHANGE,
        1, "MISSING+UNEXPECTED: ",
    ),
    Bug(
        "a last line without a line ending is cut out of the input itself",
        "engine/proof.py", "    request = parse(operation, inputs, end)\n",
        "    for role, raw in list(inputs.items()):\n"
        "        inputs[role] = raw[:raw.rfind(b'\\n') + 1] or raw\n"
        "    request = parse(operation, inputs, end)\n",
        "check",
        # Without its last line the new list does exactly what the ticket asks.
        {
            "old": DENY_ALL,
            "new": HEADER + "permit tcp any any\npermit udp any any eq 53",
            "ticket": "permit tcp any any\n",
        },
        1, "UNEXPECTED: traffic outside the ticket changed\n"
        "UNEXPECTED: udp 0.0.0.0 -> 0.0.0.0 port 53\n",
    ),
)

# The checker looks only at the lowest packet of a region, not at all of it.
CORNER_ONLY = (
    "checker/index.py",
    "        found = self.intersecting(root, region)\n",
    "        port_end = None if region.port_lo is None else region.port_lo + 1\n"
    "        corner = Region(region.src_lo, region.src_lo + 1, region.dst_lo,\n"
    "                        region.dst_lo + 1, region.port_lo, port_end)\n"
    "        return self.corner_winner(self.intersecting(root, corner))\n\n"
    "    def corner_winner(self, found):\n"
    "        rule = self._rules[(found & -found).bit_length() - 1]\n"
    "        return Winner(rule.line, rule.seq, rule.action)\n\n"
    "    def unused(self, root, region, count_comparison):\n"
    "        found = self.intersecting(root, region)\n",
)


class PlantedBugs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def program(self, file=None, line=None, broken=None):
        """A fresh copy of the program, with at most one thing changed."""
        home = tempfile.mkdtemp(dir=self.folder)
        package = os.path.join(home, "aclproof")
        shutil.copytree(PACKAGE, package, ignore=shutil.ignore_patterns("__pycache__"))
        if file is not None:
            path = os.path.join(package, *file.split("/"))
            with open(path, encoding="utf-8") as stream:
                source = stream.read()
            self.assertEqual(source.count(line), 1, "the line this bug changes has moved")
            with open(path, "w", encoding="utf-8") as stream:
                stream.write(source.replace(line, broken))
        return home

    def write(self, inputs):
        """Save the inputs and return their paths by role."""
        home = tempfile.mkdtemp(dir=self.folder)
        paths = {role: os.path.join(home, role) for role in inputs}
        for role, text in inputs.items():
            with open(paths[role], "w", encoding="ascii", newline="\n") as stream:
                stream.write(text)
        return paths

    def python(self, home, *arguments):
        return subprocess.run(
            [sys.executable, *arguments], cwd=home, capture_output=True, text=True, timeout=30
        )

    def test_twelve_engine_bugs_never_reach_the_user(self):
        self.assertEqual(len(ENGINE_BUGS), 12)
        real = self.program()
        for bug in ENGINE_BUGS:
            with self.subTest(bug=bug.name):
                paths = self.write(bug.inputs)
                command = ("-m", "aclproof", bug.operation, *paths.values())
                alone = ("-c", ENGINE_ALONE, bug.operation)
                alone += tuple(word for pair in paths.items() for word in pair)

                right = self.python(real, *command)
                self.assertEqual(right.returncode, bug.status)
                self.assertTrue((right.stdout + right.stderr).startswith(bug.answer))

                broken = self.program(bug.file, bug.line, bug.broken)
                honest, wrong = self.python(real, *alone), self.python(broken, *alone)
                self.assertEqual((honest.returncode, wrong.returncode), (0, 0))
                self.assertNotEqual(wrong.stdout, honest.stdout)

                stopped = self.python(broken, *command)
                self.assertEqual((stopped.returncode, stopped.stdout), (3, ""))
                self.assertTrue(stopped.stderr.startswith("CHECK_FAILED "))

    def test_a_checker_that_looks_only_at_corners_is_fooled_and_the_real_one_is_not(self):
        # Line 2 matches a single source, the very last address. The forged proof
        # says that line 3 decides all TCP traffic, which is true of every
        # address but that one.
        text = HEADER + "permit tcp host 255.255.255.255 any\ndeny ip any any\n"
        digest = hashlib.sha256(text.encode()).hexdigest()
        records = ['["header",1,2,"diff","WEB","ipv4-unfragmented-v1"]']
        records += [f'["input","{role}",{len(text)},"{digest}"]' for role in ("old", "new")]
        for root in ("TCP", "UDP", "ICMP", "OTHER"):
            records += [f'["root","{root}"]', '["leaf",3,null,"deny",3,null,"deny",null]']
        records += ['["summary","UNCHANGED",null,4,0,0]', '["end"]']
        files = {"old": text, "new": text, "proof": "\n".join(records) + "\n"}
        command = ("-m", "aclproof", "verify", "diff", *self.write(files).values())

        real = self.python(self.program(), *command)
        self.assertEqual((real.returncode, real.stdout), (3, ""))
        # The first leaf is the fifth record.
        self.assertEqual(real.stderr, "CHECK_FAILED proof:5:1 verification failed winner\n")

        fooled = self.python(self.program(*CORNER_ONLY), *command)
        self.assertEqual(fooled.returncode, 0)
        self.assertTrue(fooled.stdout.startswith("UNCHANGED: "))


if __name__ == "__main__":
    unittest.main()
