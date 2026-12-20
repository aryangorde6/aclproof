"""Small things in the command line that could break without another test noticing.

Each case here was found by changing `aclproof/cli.py` in one small way and seeing
the rest of the suite still pass. Expected values come from docs/SPEC.md and the
README, not from the program's output.
"""

import os
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from aclproof import cli
from tests.test_cli import ANY, PERMITTED, CommandLine, Half, acl, decision
from tests.test_review_cases import Files, run_cli

SOURCE, TARGET = 3221225985, 167772425  # 192.0.2.1 and 10.0.1.9


class ByteLimits(CommandLine):
    """Spec 4.1: 1,048,576 bytes for a list, 4,096 for a ticket or packet, 4,194,304 for a proof."""

    LIST, LINE, PROOF = 1_048_576, 4_096, 4_194_304

    def test_every_input_is_read_to_one_byte_past_its_own_limit(self):
        # One byte over is enough to refuse a file. One byte under would cut a legal one short.
        for operation, limits in (
            ("decide", {"acl": self.LIST, "packet": self.LINE}),
            ("diff", {"old": self.LIST, "new": self.LIST}),
            ("check", {"old": self.LIST, "new": self.LIST, "ticket": self.LINE}),
        ):
            with self.subTest(operation=operation):
                paths = [self.write(role, b"x" * (limit + 9)) for role, limit in limits.items()]
                self.run_main(operation, *paths)
                read = {role: len(data) for role, data in self.engine.inputs.items()}
                self.assertEqual(read, {role: limit + 1 for role, limit in limits.items()})

    def test_a_saved_proof_is_read_to_one_byte_past_its_limit(self):
        proof = self.write("long.proof", b"x" * (self.PROOF + 9))
        self.run_main("verify", "decide", self.acl, self.packet, proof)
        self.assertEqual(len(self.checker.received_proof), self.PROOF + 1)


class LargestList(Files):
    def test_a_list_of_exactly_1_mib_is_answered_and_one_byte_more_is_not(self):
        # 28 + 18 bytes of list, then 255 full lines of 4,096 blanks and one of 3,795.
        rules = self.HEADER + b"permit ip any any\n"
        full = rules + (b" " * 4096 + b"\n") * 255 + b" " * 3795
        self.assertEqual(len(full), 1_048_576)
        packet = self.file("packet", self.PACKET)

        result = run_cli("decide", self.file("full", full), packet)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual(
            result.stdout, b"PERMIT: tcp 192.0.2.1 -> 10.0.1.9 port 443\ndecided by line 2\n"
        )
        self.assertRefused(
            run_cli("decide", self.file("over", full + b" "), packet),
            b"INPUT_TOO_LARGE acl:258:3796 input byte limit exceeded\n",
        )


class Wording(CommandLine):
    """Headlines, findings and warnings, word for word."""

    def compare(self, operation, verdict, witnesses=(), satisfied=None):
        result = SimpleNamespace(
            verdict=verdict, exit_status=1 if witnesses else 0, already_satisfied=satisfied,
            witnesses=witnesses, point=None, leaf_count=4, warnings=(),
        )
        view = (acl("old", decision(2)), acl("new", decision(2)), ("ticket",))
        paths = (self.acl,) * len(cli.ROLES[operation])
        halves = {"engine": Half(view), "checker": Half(view, result=result)}
        status, out, err = self.run_main(operation, *paths, **halves)
        self.assertEqual((status, err), (result.exit_status, b""))
        *lines, last = out.decode().splitlines()
        self.assertEqual(last, "checked independently: 4 regions")
        return lines

    def test_nothing_changed(self):
        self.assertEqual(
            self.compare("diff", "UNCHANGED"),
            ["UNCHANGED: the two lists decide every packet the same way"],
        )

    def test_access_closed_in_each_protocol(self):
        for number, name, port, ending in (
            (1, "icmp", None, ""), (6, "tcp", 22, " port 22"), (17, "udp", 53, " port 53"),
            (47, "protocol 47", None, ""),
        ):
            witness = ("CLOSED", number, SOURCE, TARGET, port,
                       2, None, "permit", None, 0, None, "deny")
            with self.subTest(protocol=number):
                self.assertEqual(
                    self.compare("diff", "CHANGED", (witness,)),
                    [
                        "CHANGED: the two lists decide some packets differently",
                        f"CLOSED: {name} 192.0.2.1 -> 10.0.1.9{ending}",
                        "  was permitted by old line 2, "
                        "now denied by the new implicit deny (no line matched)",
                    ],
                )

    def test_each_warning_has_its_own_line(self):
        warnings = (("LOGGING_IGNORED", "acl", 2, 19, "log excluded from decision"),
                    ("LOGGING_IGNORED", "acl", 3, 17, "log-input excluded from decision"))
        result = SimpleNamespace(**{**vars(PERMITTED), "warnings": warnings})
        status, out, err = self.decide(checker=Half(result=result))
        self.assertEqual((status, out[:7]), (0, b"PERMIT:"))
        self.assertEqual(
            err,
            b"LOGGING_IGNORED acl:2:19 log excluded from decision\n"
            b"LOGGING_IGNORED acl:3:17 log-input excluded from decision\n",
        )

    def test_a_ticket_that_denies(self):
        missing = ("MISSING", 6, SOURCE, TARGET, 22, 2, 10, "permit", "deny", 3, 20, "permit")
        self.assertEqual(
            self.compare("check", "MISSING", (missing,), False),
            [
                "MISSING: part of the ticket was not done",
                "MISSING: tcp 192.0.2.1 -> 10.0.1.9 port 22",
                "  the ticket says deny, but it is permitted by new line 3 (sequence 20)",
            ],
        )

    def test_a_ticket_that_the_old_list_already_met(self):
        exact = "EXACT: the change does what the ticket says and nothing else"
        note = "note: the old list already did what the ticket asks"
        self.assertEqual(self.compare("check", "EXACT", (), True), [exact, note])
        self.assertEqual(self.compare("check", "EXACT", (), False), [exact])


class Requests(CommandLine):
    def test_the_proof_option_can_stand_anywhere(self):
        files = [self.acl, self.packet]
        for place in range(4):
            saved = os.path.join(self.folder, f"{place}.proof")
            argv = ["decide", *files]
            argv[place:place] = ["--proof", saved]
            with self.subTest(place=place):
                self.assertEqual(self.run_main(*argv)[0], 0)
                with open(saved, "rb") as stream:
                    self.assertEqual(stream.read(), b"proof\n")

    def test_verify_without_files_is_refused_as_a_bad_request(self):
        for argv in (("verify",), ("verify", "decide")):
            with self.subTest(argv=argv):
                status, out, err = self.run_main(*argv)
                self.assertEqual((status, out), (2, b""))
                self.assertTrue(err.startswith(b"USAGE request:1:1 "))

    def test_help_comes_first_whatever_follows_it(self):
        for argv in (("-h",), ("--help",), ("-h", "check"), ("--help", self.acl)):
            with self.subTest(argv=argv):
                status, out, err = self.run_main(*argv)
                self.assertEqual((status, err), (0, b""))
                self.assertTrue(out.startswith(b"aclproof: does this firewall change do only"))
                self.assertTrue(out.endswith(b"3 when there is no verified answer.\n"))

    def test_a_port_name_with_a_digit_gets_the_hint_too(self):
        refusal = ("UNSUPPORTED_PORT", "acl", 2, 23, "unsupported port token x11", 2)
        outcome = self.decide(engine=Half(refusal=refusal), checker=Half(refusal=refusal))
        self.assertNoAnswer(outcome, 2, (
            b"UNSUPPORTED_PORT acl:2:23 unsupported port token x11\n"
            b"hint: write the port number instead\n"
        ))

    def test_a_port_operator_gets_no_hint(self):
        for token in ("eq", "gt", "lt", "neq", "range"):
            refusal = ("UNSUPPORTED_PORT", "acl", 2, 19, f"unsupported port token {token}", 2)
            with self.subTest(token=token):
                outcome = self.decide(engine=Half(refusal=refusal), checker=Half(refusal=refusal))
                message = f"UNSUPPORTED_PORT acl:2:19 unsupported port token {token}\n"
                self.assertNoAnswer(outcome, 2, message.encode())


class PlaceOfADisagreement(CommandLine):
    """Spec 4.3: a parser disagreement points to the earliest disputed place."""

    ACL = acl("old", decision(2)), acl("new", decision(2))

    def check(self, engine, checker, place):
        paths = (self.acl, self.acl, self.packet)
        for halves in ((engine, checker), (checker, engine)):
            outcome = self.run_main("check", *paths, engine=halves[0], checker=halves[1])
            message = f"CHECK_FAILED {place} verification failed parser\n".encode()
            self.assertNoAnswer(outcome, 3, message)

    def ticket(self, line, column, port):
        return ("ticket", "ticket", line, column, "permit", "tcp", *ANY, *ANY, port, port)

    def test_two_readings_of_the_ticket(self):
        first = Half((*self.ACL, self.ticket(1, 5, 443)))
        for second, place in (((1, 5, 444), "ticket:1:5"), ((2, 3, 443), "ticket:1:5"),
                              ((1, 1, 443), "ticket:1:1")):
            with self.subTest(second=second):
                self.check(first, Half((*self.ACL, self.ticket(*second))), place)

    def test_two_readings_of_the_list_name(self):
        ticket = self.ticket(1, 1, 443)
        other = acl("new", decision(3), name="web")
        self.check(Half((*self.ACL, ticket)), Half((self.ACL[0], other, ticket)), "new:1:1")

    def test_one_half_finds_a_line_that_the_other_does_not(self):
        ticket = self.ticket(1, 1, 443)
        longer = acl("new", decision(2), decision(7))
        self.check(Half((*self.ACL, ticket)), Half((self.ACL[0], longer, ticket)), "new:7:2")

    def test_two_refusals(self):
        def refuse(role, line, column):
            return Half(refusal=("BAD_PORT", role, line, column, "expected port 0 to 65535", 2))

        for one, other, place in (
            (("old", 4, 30), ("old", 4, 12), "old:4:12"),
            (("old", 4, 30), ("old", 3, 40), "old:3:40"),
            (("new", 1, 1), ("old", 9, 9), "old:9:9"),
            (("ticket", 1, 1), ("request", 1, 1), "request:1:1"),
        ):
            with self.subTest(one=one, other=other):
                self.check(refuse(*one), refuse(*other), place)


class SavingAProof(CommandLine):
    NOT_SAVED = b"IO_ERROR proof:1:1 cannot write proof\n"

    def setUp(self):
        super().setUp()
        self.saved = self.write("web.proof", b"an older proof\n")

    def save(self, *paths):
        return self.run_main("decide", *(paths or (self.acl, self.packet)), "--proof", self.saved)

    def read(self, path):
        with open(path, "rb") as stream:
            return stream.read()

    def test_an_older_proof_is_replaced(self):
        self.assertEqual(self.save()[0], 0)
        self.assertEqual(self.read(self.saved), b"proof\n")

    def test_a_missing_input_is_named_even_if_the_proof_exists(self):
        outcome = self.save(os.path.join(self.folder, "missing"), self.packet)
        self.assertNoAnswer(outcome, 2, b"IO_ERROR acl:1:1 cannot read input\n")

    def test_a_failed_save_leaves_the_folder_as_it_was(self):
        before = sorted(os.listdir(self.folder))
        with mock.patch.object(cli.os, "replace", side_effect=OSError):
            self.assertNoAnswer(self.save(), 2, self.NOT_SAVED)
        self.assertEqual(sorted(os.listdir(self.folder)), before)
        self.assertEqual(self.read(self.saved), b"an older proof\n")

    def test_someone_elses_file_is_never_written_or_removed(self):
        # Whatever name the half-written proof gets, another file may already have it.
        names = []

        def taken(path, mode="r", *rest, **options):
            if "x" in mode:
                names.append(path)
                with open(path, "wb") as stream:
                    stream.write(b"not yours\n")
            return open(path, mode, *rest, **options)

        with mock.patch.object(cli, "open", taken, create=True):
            self.assertNoAnswer(self.save(), 2, self.NOT_SAVED)
        self.assertEqual([self.read(name) for name in names], [b"not yours\n"])
        # In the same folder, so that the last step is only a change of name.
        self.assertEqual([os.path.dirname(name) for name in names], [self.folder])


class OneRun(CommandLine):
    def test_every_step_shares_one_deadline_of_five_seconds(self):
        seen = []

        class Timed(Half):
            def describe(self, *args, deadline=None):
                seen.append(deadline)
                return super().describe(*args, deadline=deadline)

            def run(self, *args, deadline=None):
                seen.append(deadline)
                return super().run(*args, deadline=deadline)

            def verify(self, *args, deadline=None):
                seen.append(deadline)
                return super().verify(*args, deadline=deadline)

        saved = self.write("saved.proof", b"proof\n")
        for argv, steps in (
            (("decide", self.acl, self.packet), 4),
            (("verify", "decide", self.acl, self.packet, saved), 1),
        ):
            with self.subTest(command=argv[0]):
                seen.clear()
                before = time.monotonic()
                self.run_main(*argv, engine=Timed(), checker=Timed())
                after = time.monotonic()
                self.assertEqual((len(seen), len(set(seen))), (steps, 1))
                self.assertTrue(before + 5 <= seen[0] <= after + 5)

    def test_a_limit_reached_by_either_half_is_reported_as_itself(self):
        limit = ("INDETERMINATE", "request", 1, 1, "limit leaves exceeded", 3)
        message = b"INDETERMINATE request:1:1 limit leaves exceeded\n"
        for halves in ({"engine": Half(proof=limit)}, {"checker": Half(result=limit)}):
            with self.subTest(half=list(halves)):
                self.assertNoAnswer(self.decide(**halves), 3, message)

    def test_stopping_the_program_is_not_an_answer(self):
        with mock.patch.object(cli, "read_bounded", side_effect=KeyboardInterrupt):
            self.assertNoAnswer(self.decide(), 130, b"")


if __name__ == "__main__":
    unittest.main()
