"""Public error boundary, including hostile bytes and simulated faults (§4.3)."""

import random
import unittest
from typing import get_type_hints
from unittest.mock import patch

from aclproof.engine import Diagnostic, describe, run
from aclproof.engine.budget import Budget
from aclproof.engine.comparison import Finding, _replay
from aclproof.engine.diagnostics import public_call
from aclproof.engine.grammar import Packet
from aclproof.engine.parser import parse

from .test_decide import HEADER, POINT


class Boundary(unittest.TestCase):
    def test_public_decorator_annotations_resolve(self):
        # A missing type name breaks import on Python 3.10–3.13. Force
        # the same lookup on versions that defer evaluating annotations.
        get_type_hints(public_call)

    def test_unexpected_faults_do_not_escape(self):
        inputs = {"acl": HEADER + b"permit ip any any", "packet": POINT}
        for func in (describe, run):
            with self.subTest(func=func.__name__), \
                    patch("aclproof.engine.diagnostics.monotonic", side_effect=RuntimeError("fault")):
                with self.assertRaises(Diagnostic) as caught:
                    func("decide", inputs)
                self.assertEqual(str(caught.exception), "INTERNAL_ERROR request:1:1 internal error, no answer")
                self.assertEqual(caught.exception.exit_status, 3)

    def test_replay_disagreement_withholds_proof(self):
        inputs = {"old": HEADER + b"deny ip any any", "new": HEADER + b"permit ip any any"}
        # A fabricated replay reference must invalidate even a correct action.
        with patch("aclproof.engine.comparison.decide",
                   side_effect=[(8, None, "deny"), (2, None, "permit")]):
            with self.assertRaisesRegex(Diagnostic, "INTERNAL_ERROR request:1:1 internal error, no answer"):
                run("diff", inputs)

    def test_replay_rejects_inconsistent_findings(self):
        # §4.5 requires exact references, expected action, category and a
        # real disagreement. TCP opens on line 2. UDP stays denied on line 3.
        data = {"old": HEADER + b"deny ip any any",
                "new": HEADER + b"permit tcp any any\ndeny ip any any"}
        request = parse("diff", data, float("inf"))
        tcp, udp = Packet(6, 0, 0, 0), Packet(17, 0, 0, 0)
        deny, permit = (2, None, "deny"), (2, None, "permit")
        for fault, category, finding in (
            ("new reference", "OPENED", Finding(0, tcp, deny, (8, None, "permit"), "deny")),
            ("expected action", "OPENED", Finding(0, tcp, deny, permit, "permit")),
            ("category", "CLOSED", Finding(0, tcp, deny, permit, "deny")),
            ("no change", "CLOSED", Finding(1, udp, deny, (3, None, "deny"), "deny")),
        ):
            with self.subTest(fault=fault):
                # An inconsistent internal finding is a program fault (§4.3).
                with self.assertRaises(Diagnostic) as caught:
                    _replay(category, finding, request, Budget(float("inf")))
                self.assertEqual(str(caught.exception),
                                 "INTERNAL_ERROR request:1:1 internal error, no answer")
                self.assertEqual(caught.exception.exit_status, 3)

    def test_reserved_tokens_at_ambiguous_positions(self):
        for line, expected in (
            (b"permit icmp any any 8", "ICMP_QUALIFIER ticket:1:21 unsupported ICMP qualifier 8"),
            (b"permit tcp any any eq log", "UNSUPPORTED_PORT ticket:1:23 unsupported port token log"),
            (b"permit tcp any any log", "INVALID_TICKET ticket:1:20 expected one unnumbered decision without logging"),
        ):
            with self.subTest(line=line):
                inputs = {"old": HEADER + b"deny ip any any", "new": HEADER + b"deny ip any any",
                          "ticket": line}
                with self.assertRaises(Diagnostic) as caught:
                    run("check", inputs)
                self.assertEqual(str(caught.exception), expected)

    def test_damaged_inputs_agree_or_fail_cleanly(self):
        # Seeded changes can be valid. The property is parser agreement on
        # refusal or successful proof production, never an internal fault.
        rng = random.Random(4328)
        sources = {"old": HEADER + b"9 permit tcp any any eq www\n",
                   "new": HEADER + b"deny ip host 1.2.3.4 any\n",
                   "ticket": b"permit udp any any range 0 65535\n"}
        for i in range(500):
            role = rng.choice(tuple(sources))
            raw = sources[role]
            where = rng.randrange(len(raw) + 1)
            replacement = rng.choice((b"", b"\x00", b"\r", b"\n", b"\t", b"- syn",
                                      rng.randbytes(4), b"9" * 100))
            inputs = dict(sources)
            inputs[role] = raw[:where] + replacement + raw[where + rng.randrange(4):]
            with self.subTest(iteration=i, role=role):
                try:
                    describe("check", inputs)
                except Diagnostic as error:
                    self.assertEqual(error.exit_status, 2)
                    # §4.3 always cites the new name even when editing old.
                    if error.code == "NAME_MISMATCH":
                        self.assertEqual(error.role, "new")
                        if role == "old":
                            self.assertEqual((error.line, error.column), (1, 25))
                    else:
                        self.assertEqual(error.role, role)
                    with self.assertRaises(Diagnostic) as caught:
                        run("check", inputs)
                    self.assertEqual(caught.exception.args, error.args)
                else:
                    self.assertTrue(run("check", inputs).endswith(b'["end"]\n'))
