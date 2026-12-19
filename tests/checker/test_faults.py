"""Failures that are not the fault of a source or a proof: defects, time, misuse."""

import ast
import itertools
import sys
from pathlib import Path
from unittest import mock

import aclproof.checker
from aclproof.checker import api, budget, describe, diagnostics, verifier, verify
from aclproof.checker.regions import IMPLICIT_DENY
from tests.checker.naive_producer import produce
from tests.checker.support import ACL, HEADER, PACKET, CheckerTestCase

CHANGE = {"old": HEADER + b"deny ip any any\n", "new": ACL}
PROOF = "".join(record + "\n" for record in produce("diff", CHANGE)).encode()


class ExitStatusTest(CheckerTestCase):
    def test_every_code_has_its_exit_status(self):
        # The §4.3 table. Exit 3 is only for "no verified answer".
        refused = (
            "USAGE IO_ERROR INPUT_TOO_LARGE TOO_MANY_LINES LINE_TOO_LONG BAD_BYTE "
            "SHOW_OUTPUT UNSUPPORTED_ACL BAD_HEADER MULTIPLE_ACLS NAME_MISMATCH "
            "EMPTY_ACL BAD_REMARK BAD_SEQUENCE MIXED_SEQUENCE DUPLICATE_SEQUENCE "
            "DUPLICATE_ACE BAD_ACTION MISSING_PROTOCOL UNSUPPORTED_PROTOCOL "
            "BAD_ADDRESS BAD_WILDCARD UNSUPPORTED_WILDCARD SOURCE_PORT "
            "UNSUPPORTED_PORT BAD_PORT BAD_RANGE UNSUPPORTED_KEYWORD ICMP_QUALIFIER "
            "EXTRA_TOKEN INVALID_TICKET INVALID_PACKET"
        )
        unanswered = "INDETERMINATE CHECK_FAILED INTERNAL_ERROR"
        for codes, status in ((refused, 2), (unanswered, 3)):
            for code in codes.split():
                found = diagnostics.failure(code, "acl", 1, 1, "detail")
                self.assertEqual((code, found.exit_status), (code, status))


class InternalErrorTest(CheckerTestCase):
    def assert_internal(self, call, *args):
        found = self.refusal(call, *args)
        self.assertEqual(
            str(found), "INTERNAL_ERROR request:1:1 internal error, no answer"
        )
        self.assertEqual(found.exit_status, 3)
        return found

    def test_unexpected_exception_becomes_internal_error(self):
        fault = KeyError("a defect")
        with mock.patch.object(api, "parse_sources", side_effect=fault):
            found = self.assert_internal(describe, "diff", CHANGE)
            self.assertIs(found.__cause__, fault)
            self.assert_internal(verify, "diff", CHANGE, PROOF)

    def test_replay_that_contradicts_the_leaves_gives_no_answer(self):
        # Simulates a defect in the point scan. The proof itself is valid.
        with mock.patch.object(verifier, "packet_winner", return_value=IMPLICIT_DENY):
            self.assert_internal(verify, "diff", CHANGE, PROOF)


class DeadlineTest(CheckerTestCase):
    def assert_every_clock_read_can_stop(self, call, *args):
        """Let time run out at each clock read in turn, then not at all."""

        def run(deadline):
            # The clock reads 0, 1, 2 and so on, one step per reading.
            clock = mock.Mock()
            clock.monotonic.side_effect = itertools.count()
            with mock.patch.object(budget, "time", clock):
                try:
                    result = call(*args, deadline=deadline)
                except aclproof.checker.Diagnostic as stopped:
                    result = str(stopped)
            return result, clock.monotonic.call_count

        answer, reads = run(float("inf"))
        self.assertNotIsInstance(answer, str)
        for read in range(reads):
            self.assertEqual(
                run(read - 0.5),
                ("INDETERMINATE request:1:1 limit time exceeded", read + 1),
            )
        self.assertEqual(run(reads - 0.5), (answer, reads))
        return reads

    def test_describe(self):
        # One read before the inputs, one for each of the four lines, one before
        # release.
        reads = self.assert_every_clock_read_can_stop(describe, "diff", CHANGE)
        self.assertEqual(reads, 6)
        # A last line without a line feed is timed like any other.
        cut = {role: text[:-1] for role, text in CHANGE.items()}
        self.assertEqual(self.assert_every_clock_read_can_stop(describe, "diff", cut), 6)

    def test_verify(self):
        # One read before the inputs, four lines, one before the proof, one for
        # each of 14 records, one before release. Records: header, 2 inputs, 4
        # roots, 4 leaves, witness, summary, end.
        reads = self.assert_every_clock_read_can_stop(verify, "diff", CHANGE, PROOF)
        self.assertEqual(reads, 1 + 4 + 1 + 14 + 1)

    def test_time_spent_preparing_the_answer_counts(self):
        # Thousands of warnings take a while to format. Here the first one is
        # enough to use up the time, long after the last record was read.
        inputs = {"old": HEADER + b"deny ip any any log\n", "new": ACL}
        proof = "".join(record + "\n" for record in produce("diff", inputs)).encode()
        clock = mock.Mock()
        clock.monotonic.return_value = 0.0
        formatted = []

        def slow(warning):
            clock.monotonic.return_value = 9.0
            formatted.append(warning)
            return warning

        with (
            mock.patch.object(budget, "time", clock),
            mock.patch.object(verifier, "_printable", slow),
        ):
            found = self.refusal(verify, "diff", inputs, proof, deadline=5.0)
        self.assertEqual(str(found), "INDETERMINATE request:1:1 limit time exceeded")
        self.assertEqual(len(formatted), 1)

    def test_clock_is_read_during_long_scans(self):
        spent = budget.Budget(deadline=0.0)
        for _ in range(4095):
            spent.compare(9)
        found = self.refusal(spent.compare, 9)
        self.assertEqual(str(found), "INDETERMINATE request:1:1 limit time exceeded")

    def test_time_is_reported_before_the_other_limits(self):
        spent = budget.Budget(deadline=0.0)
        spent.leaves = budget.MAX_LEAVES
        spent.comparisons = budget.MAX_COMPARISONS
        for call in (
            lambda: spent.check_proof_size(b"\n" * (budget.MAX_PROOF_BYTES + 1)),
            lambda: spent.open_leaves(1, 9),
            lambda: spent.compare(9),
        ):
            self.assertIn("limit time exceeded", str(self.refusal(call)))

    def test_limits_of_the_contract(self):
        self.assertEqual(budget.MAX_PROOF_BYTES, 4_194_304)
        self.assertEqual(budget.MAX_LEAVES, 20_000)
        self.assertEqual(budget.MAX_COMPARISONS, 8_000_000)

    def test_default_deadline_is_five_seconds_from_the_start(self):
        with mock.patch.object(budget.time, "monotonic", return_value=100.0):
            self.assertEqual(budget.Budget(None).deadline, 105.0)


class MisuseTest(CheckerTestCase):
    """Inputs and proofs are bytes. The contract is silent on other types, so they are USAGE."""

    def assert_usage(self, call, *args):
        found = self.refusal(call, *args)
        self.assertEqual(
            str(found), "USAGE request:1:1 invalid operation or input roles"
        )
        self.assertEqual(found.exit_status, 2)

    def test_values_that_are_not_bytes(self):
        for value in (ACL.decode(), bytearray(ACL), None):
            with self.subTest(type=type(value)):
                self.assert_usage(describe, "decide", {"acl": value, "packet": PACKET})
                self.assert_usage(verify, "diff", CHANGE, value)
        self.assert_usage(describe, None, CHANGE)
        self.assert_usage(describe, ["diff"], CHANGE)
        self.assert_usage(describe, "diff", [ACL, ACL])
        self.assert_usage(describe, "diff", ["old", "new"])

    def test_invocation_is_checked_before_the_inputs(self):
        self.assert_usage(verify, "diff", {"old": b"", "new": b""}, None)


class IndependenceTest(CheckerTestCase):
    def test_imports_are_this_package_or_the_standard_library(self):
        folder = Path(aclproof.checker.__file__).parent
        modules = sorted(folder.glob("**/*.py"))
        self.assertGreater(len(modules), 5)
        for path in modules:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom) and node.level:
                    # One dot stays inside this package. Two would leave it.
                    self.assertEqual(node.level, 1, path)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = (
                        [node.module]
                        if isinstance(node, ast.ImportFrom)
                        else [alias.name for alias in node.names]
                    )
                    for name in names:
                        self.assertIn(
                            name.split(".")[0], sys.stdlib_module_names, path
                        )
