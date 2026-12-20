"""The command line with stand-ins for the engine and the checker.

The real engine and checker are written to agree, so the paths that matter most
(a disagreement, a rejected proof, a crash) never happen in normal use. Here each
half is a stand-in that misbehaves in one chosen way, and the test checks that no
answer comes out.
"""

import ast
import contextlib
import hashlib
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from aclproof import cli

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ANY = (0, 4294967295)


def decision(line, seq=None, action="permit", port=(None, None)):
    """One `ip any any` decision in the described form, starting at column 2."""
    return (line, 2, seq, action, "ip", *ANY, *ANY, *port)


def acl(role, *decisions, name="WEB", warnings=()):
    return ("acl", role, name, decisions, warnings)


PACKET = ("packet", "packet", 6, 1, 2, 443)
DECIDE_VIEW = (acl("acl", decision(2)), PACKET)

PERMITTED = SimpleNamespace(
    verdict="PERMIT", exit_status=0, already_satisfied=None, witnesses=(),
    point=(6, 3221225985, 167772425, 443, 2, 10, "permit"), warnings=(), leaf_count=0,
)


class Half:
    """A stand-in for one package, with its own Diagnostic class like the real ones."""

    def __init__(self, view=DECIDE_VIEW, refusal=None, proof=b"proof\n", result=PERMITTED):
        self.Diagnostic = type("Diagnostic", (FakeDiagnostic,), {})
        self.view, self.refusal, self.proof, self.result = view, refusal, proof, result
        self.calls = []

    def describe(self, operation, inputs, *, deadline=None):
        self.calls.append("describe")
        self.inputs, self.deadline = inputs, deadline
        if self.refusal is not None:
            raise self.Diagnostic(*self.refusal)
        return self.view

    def run(self, operation, inputs, *, deadline=None):
        self.calls.append("run")
        if isinstance(self.proof, tuple):
            raise self.Diagnostic(*self.proof)
        return self.proof

    def verify(self, operation, inputs, proof, *, deadline=None):
        self.calls.append("verify")
        self.received_proof = proof
        if isinstance(self.result, tuple):
            raise self.Diagnostic(*self.result)
        return self.result


class FakeDiagnostic(Exception):
    def __init__(self, code, role, line, column, detail, exit_status):
        super().__init__(code)
        self.code, self.role, self.line, self.column = code, role, line, column
        self.detail, self.exit_status = detail, exit_status


BAD_PORT = ("BAD_PORT", "acl", 4, 30, "expected port 0 to 65535", 2)


class CommandLine(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        self.acl = self.write("web.acl", b"acl bytes\n")
        self.packet = self.write("one.packet", b"packet bytes\n")

    def write(self, name, data):
        path = os.path.join(self.folder, name)
        with open(path, "wb") as stream:
            stream.write(data)
        return path

    def run_main(self, *argv, engine=None, checker=None):
        self.engine = engine or Half()
        self.checker = checker or Half()
        out, err = io.TextIOWrapper(io.BytesIO()), io.TextIOWrapper(io.BytesIO())
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(list(argv), engine=self.engine, checker=self.checker)
        return status, out.buffer.getvalue(), err.buffer.getvalue()

    def decide(self, **halves):
        return self.run_main("decide", self.acl, self.packet, **halves)

    def assertNoAnswer(self, outcome, status, message):
        self.assertEqual(outcome, (status, b"", message))


class Requests(CommandLine):
    USAGE = b"USAGE request:1:1 invalid operation or input roles\nhint: python3 -m aclproof --help\n"

    def test_wrong_operation_or_number_of_files_is_refused(self):
        for argv in (
            (),
            ("permit", self.acl, self.packet),
            ("decide", self.acl),
            ("decide", self.acl, self.packet, self.packet),
            ("check", self.acl, self.acl),
            ("decide", self.acl, self.packet, "--proof"),
            ("verify", "decide", self.acl, self.packet),
            ("verify", "decide", self.acl, self.packet, "p", "--proof", "q"),
        ):
            with self.subTest(argv=argv):
                self.assertNoAnswer(self.run_main(*argv), 2, self.USAGE)

    def test_help_prints_the_commands_and_exits_0(self):
        status, out, err = self.run_main("--help")
        self.assertEqual((status, err), (0, b""))
        self.assertIn(b"python3 -m aclproof check OLD NEW TICKET", out)

    def test_missing_file_and_folder_are_refused_without_printing_the_path(self):
        for path in (os.path.join(self.folder, "missing"), self.folder):
            outcome = self.run_main("decide", self.acl, path)
            self.assertNoAnswer(outcome, 2, b"IO_ERROR packet:1:1 cannot read input\n")

    def test_a_missing_file_is_reported_before_a_malformed_one(self):
        # Every file is read before any of them is parsed.
        missing = os.path.join(self.folder, "missing")
        for command, role in ((("decide", self.acl, missing), b"packet"),
                              (("verify", "decide", self.acl, self.packet, missing), b"proof")):
            with self.subTest(command=command[0]):
                outcome = self.run_main(
                    *command, engine=Half(refusal=BAD_PORT), checker=Half(result=BAD_PORT)
                )
                self.assertNoAnswer(outcome, 2, b"IO_ERROR %s:1:1 cannot read input\n" % role)
                self.assertEqual(self.engine.calls + self.checker.calls, [])

    def test_one_byte_past_the_limit_is_read_and_no_more(self):
        self.packet = self.write("long.packet", b"x" * 5000)
        self.decide()
        self.assertEqual(len(self.engine.inputs["packet"]), 4097)
        self.assertEqual(self.engine.inputs["acl"], b"acl bytes\n")


    def test_waiting_for_a_slow_input_does_not_use_up_the_time_limit(self):
        # A list can arrive through a pipe from a router that takes a while.
        finished = []

        def slow(role, path):
            time.sleep(0.05)
            finished.append(time.monotonic())
            return b"late\n"

        with mock.patch.object(cli, "read_bounded", slow):
            self.decide()
        self.assertGreaterEqual(self.engine.deadline, finished[-1] + cli.RUN_SECONDS)


class Disagreement(CommandLine):
    """Whatever the two halves disagree about, the answer is withheld."""

    def parser_failure(self, place):
        return b"CHECK_FAILED %s verification failed parser\n" % place

    def test_same_refusal_from_both_is_the_answer(self):
        outcome = self.decide(engine=Half(refusal=BAD_PORT), checker=Half(refusal=BAD_PORT))
        self.assertNoAnswer(outcome, 2, b"BAD_PORT acl:4:30 expected port 0 to 65535\n")
        self.assertEqual(self.engine.calls, ["describe"])

    def test_one_accepts_and_the_other_refuses(self):
        for halves in ({"engine": Half(refusal=BAD_PORT)}, {"checker": Half(refusal=BAD_PORT)}):
            self.assertNoAnswer(self.decide(**halves), 3, self.parser_failure(b"acl:4:30"))

    def test_different_refusals_point_to_the_earlier_one(self):
        later = ("INVALID_PACKET", "packet", 1, 1, "expected unfragmented protocol", 2)
        outcome = self.decide(engine=Half(refusal=later), checker=Half(refusal=BAD_PORT))
        self.assertNoAnswer(outcome, 3, self.parser_failure(b"acl:4:30"))

    def test_a_different_reading_of_one_decision_is_located(self):
        # The second decision differs (port 80 against 81): line 3, column 2.
        ours = (acl("acl", decision(2), decision(3, port=(80, 80))), PACKET)
        theirs = (acl("acl", decision(2), decision(3, port=(81, 81))), PACKET)
        outcome = self.decide(engine=Half(view=ours), checker=Half(view=theirs))
        self.assertNoAnswer(outcome, 3, self.parser_failure(b"acl:3:2"))

    def test_a_different_order_points_to_the_earlier_line(self):
        # Evaluation order swapped: lines 5 and 4 compete for first place.
        ours = (acl("acl", decision(5, 10), decision(4, 20)), PACKET)
        theirs = (acl("acl", decision(4, 20), decision(5, 10)), PACKET)
        outcome = self.decide(engine=Half(view=ours), checker=Half(view=theirs))
        self.assertNoAnswer(outcome, 3, self.parser_failure(b"acl:4:2"))

    def test_a_missing_warning_is_a_disagreement(self):
        warned = ("LOGGING_IGNORED", "acl", 2, 20, "log", None, None)
        ours = (acl("acl", decision(2), warnings=(warned,)), PACKET)
        outcome = self.decide(engine=Half(view=ours))
        self.assertNoAnswer(outcome, 3, self.parser_failure(b"acl:2:20"))

    def test_the_earliest_of_several_disputed_places_is_named(self):
        warned = ("LOGGING_IGNORED", "acl", 2, 20, "log", None, None)
        for ours, theirs, place in (
            # A warning on line 2 and a decision on line 3.
            (acl("acl", decision(2), decision(3, port=(80, 80)), warnings=(warned,)),
             acl("acl", decision(2), decision(3, port=(81, 81))), b"acl:2:20"),
            # Two decisions, and the later line runs first.
            (acl("acl", decision(3, 10), decision(2, 20)),
             acl("acl", decision(3, 10, "deny"), decision(2, 20, "deny")), b"acl:2:2"),
            # Only line 9 is disputed. It runs first, so the other lines move up.
            (acl("acl", decision(9, 10), decision(2, 20), decision(3, 30)),
             acl("acl", decision(2, 20), decision(3, 30)), b"acl:9:2"),
        ):
            with self.subTest(place=place):
                outcome = self.decide(engine=Half((ours, PACKET)), checker=Half((theirs, PACKET)))
                self.assertNoAnswer(outcome, 3, self.parser_failure(place))

    def test_a_different_packet_has_no_better_place_than_line_1(self):
        ours = (DECIDE_VIEW[0], ("packet", "packet", 17, 1, 2, 443))
        outcome = self.decide(engine=Half(view=ours))
        self.assertNoAnswer(outcome, 3, self.parser_failure(b"packet:1:1"))

    def test_running_out_of_time_is_reported_as_itself(self):
        slow = ("INDETERMINATE", "acl", 900, 1, "limit time exceeded", 3)
        outcome = self.decide(checker=Half(refusal=slow))
        self.assertNoAnswer(outcome, 3, b"INDETERMINATE acl:900:1 limit time exceeded\n")


class Hints(CommandLine):
    def test_a_port_name_gets_a_hint_and_an_operator_does_not(self):
        for token, hint in (("ftp-data", b"hint: write the port number instead\n"), ("gt", b"")):
            detail = f"unsupported port token {token}"
            refusal = ("UNSUPPORTED_PORT", "acl", 2, 30, detail, 2)
            outcome = self.decide(engine=Half(refusal=refusal), checker=Half(refusal=refusal))
            message = f"UNSUPPORTED_PORT acl:2:30 {detail}\n".encode() + hint
            self.assertNoAnswer(outcome, 2, message)


class Faults(CommandLine):
    def test_a_rejected_proof_prints_no_verdict_and_saves_nothing(self):
        saved = os.path.join(self.folder, "web.proof")
        rejected = ("CHECK_FAILED", "proof", 4, 1, "verification failed winner", 3)
        outcome = self.run_main(
            "decide", self.acl, self.packet, "--proof", saved, checker=Half(result=rejected)
        )
        self.assertNoAnswer(outcome, 3, b"CHECK_FAILED proof:4:1 verification failed winner\n")
        self.assertFalse(os.path.exists(saved))

    def test_a_refusal_after_both_halves_accepted_is_a_disagreement(self):
        outcome = self.decide(engine=Half(proof=BAD_PORT))
        self.assertNoAnswer(outcome, 3, b"CHECK_FAILED acl:4:30 verification failed parser\n")

    def test_a_crash_gives_no_answer_and_no_traceback(self):
        saved = os.path.join(self.folder, "web.proof")
        for broken in ({"point": None, "witnesses": None}, {"warnings": (("BAD",),)}):
            with self.subTest(broken=broken):
                result = SimpleNamespace(**{**vars(PERMITTED), **broken})
                outcome = self.run_main(
                    "decide", self.acl, self.packet, "--proof", saved, checker=Half(result=result)
                )
                self.assertNoAnswer(
                    outcome, 3, b"INTERNAL_ERROR request:1:1 internal error, no answer\n"
                )
                self.assertFalse(os.path.exists(saved))

    def test_neither_half_can_change_what_the_other_one_reads(self):
        read = []

        class Careless(Half):
            def see(self, inputs):
                read.append(dict(inputs))
                inputs["acl"] = b"something else\n"

            def describe(self, operation, inputs, *, deadline=None):
                self.see(inputs)
                return self.view

            def run(self, operation, inputs, *, deadline=None):
                self.see(inputs)
                return self.proof

            def verify(self, operation, inputs, proof, *, deadline=None):
                self.see(inputs)
                return self.result

        self.decide(engine=Careless(), checker=Careless())
        self.assertEqual(read, [{"acl": b"acl bytes\n", "packet": b"packet bytes\n"}] * 4)


class VerifiedAnswers(CommandLine):
    def test_decide_names_the_packet_and_the_line(self):
        self.assertEqual(
            self.decide(),
            (
                0,
                b"PERMIT: tcp 192.0.2.1 -> 10.0.1.9 port 443\ndecided by line 2 (sequence 10)\n",
                b"",
            ),
        )

    def test_check_explains_both_findings_and_prints_warnings(self):
        # 198.51.100.117 is 3325256821 and 192.0.2.117 is 3221226101.
        missing = ("MISSING", 6, 3221226101, 167772425, 443,
                   0, None, "deny", "permit", 4, 10, "deny")
        unexpected = ("UNEXPECTED", 47, 3325256821, 167772425, None,
                      0, None, "deny", "deny", 5, 30, "permit")
        result = SimpleNamespace(
            verdict="MISSING+UNEXPECTED", exit_status=1, already_satisfied=False, point=None,
            witnesses=(missing, unexpected), leaf_count=12,
            warnings=(("MASKED_ADDRESS", "new", 2, 13,
                       "source matches 10.1.1.0 through 10.1.1.255"),),
        )
        view = (acl("old", decision(2)), acl("new", decision(2)), ("ticket",))
        ticket = self.write("ticket", b"ticket bytes\n")
        status, out, err = self.run_main(
            "check", self.acl, self.acl, ticket, engine=Half(view), checker=Half(view, result=result)
        )
        self.assertEqual(status, 1)
        self.assertEqual(
            out.decode().splitlines(),
            [
                "MISSING+UNEXPECTED: part of the ticket was not done, and traffic outside it changed",
                "MISSING: tcp 192.0.2.117 -> 10.0.1.9 port 443",
                "  the ticket says permit, but it is denied by new line 4 (sequence 10)",
                "UNEXPECTED: protocol 47 198.51.100.117 -> 10.0.1.9",
                "  not in the ticket: was denied by the old implicit deny (no line matched), "
                "now permitted by new line 5 (sequence 30)",
                "checked independently: 12 regions",
            ],
        )
        self.assertEqual(
            err, b"MASKED_ADDRESS new:2:13 source matches 10.1.1.0 through 10.1.1.255\n"
        )

    def test_proof_option_saves_exactly_the_verified_bytes(self):
        saved = os.path.join(self.folder, "web.proof")
        status, _, _ = self.run_main("decide", self.acl, self.packet, "--proof", saved)
        with open(saved, "rb") as stream:
            self.assertEqual((status, stream.read()), (0, b"proof\n"))
        self.assertEqual(self.checker.received_proof, b"proof\n")

    def test_a_proof_that_cannot_be_saved_withholds_the_verdict(self):
        nowhere = os.path.join(self.folder, "missing", "web.proof")
        outcome = self.run_main("decide", self.acl, self.packet, "--proof", nowhere)
        self.assertNoAnswer(outcome, 2, b"IO_ERROR proof:1:1 cannot write proof\n")

    def test_the_proof_never_replaces_an_input_file(self):
        for operation, roles in cli.ROLES.items():
            files = [self.write(f"{operation}-{role}", role.encode()) for role in roles]
            for role, path in zip(roles, files):
                os.symlink(path, path + "-symbolic")
                os.link(path, path + "-hard")
                for target in (path, path + "-symbolic", path + "-hard"):
                    with self.subTest(operation=operation, target=os.path.basename(target)):
                        outcome = self.run_main(operation, *files, "--proof", target)
                        self.assertNoAnswer(outcome, 2, b"IO_ERROR proof:1:1 cannot write proof\n")
                        with open(path, "rb") as stream:
                            self.assertEqual(stream.read(), role.encode())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_the_proof_replaces_only_ordinary_files(self):
        pipe = os.path.join(self.folder, "pipe")
        os.mkfifo(pipe)
        outcome = self.run_main("decide", self.acl, self.packet, "--proof", pipe)
        self.assertNoAnswer(outcome, 2, b"IO_ERROR proof:1:1 cannot write proof\n")
        self.assertTrue(stat.S_ISFIFO(os.stat(pipe).st_mode))

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_the_proof_gets_the_usual_permissions(self):
        usual = self.write("usual", b"")
        saved = os.path.join(self.folder, "web.proof")
        self.run_main("decide", self.acl, self.packet, "--proof", saved)
        self.assertEqual(os.stat(saved).st_mode, os.stat(usual).st_mode)
        self.assertEqual(sorted(os.listdir(self.folder)), ["one.packet", "usual", "web.acl", "web.proof"])

    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_a_private_proof_stays_private_when_it_is_replaced(self):
        saved = self.write("web.proof", b"an older proof\n")
        for mode in (0o600, 0o640, 0o666):
            with self.subTest(mode=oct(mode)):
                os.chmod(saved, mode)
                self.assertEqual(self.run_main(
                    "decide", self.acl, self.packet, "--proof", saved)[0], 0)
                self.assertEqual(stat.S_IMODE(os.stat(saved).st_mode), mode)

    @unittest.skipUnless(hasattr(os, "pathconf"), "needs the longest name a folder allows")
    def test_the_longest_possible_name_can_be_used(self):
        name = "a" * os.pathconf(self.folder, "PC_NAME_MAX")
        saved = os.path.join(self.folder, name)
        self.assertEqual(self.run_main("decide", self.acl, self.packet, "--proof", saved)[0], 0)
        with open(saved, "rb") as stream:
            self.assertEqual(stream.read(), b"proof\n")

    def test_verify_uses_the_checker_and_never_the_engine(self):
        saved = self.write("web.proof", b"saved\n")
        status, out, _ = self.run_main("verify", "decide", self.acl, self.packet, saved)
        self.assertEqual((status, out[:7]), (0, b"PERMIT:"))
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.checker.received_proof, b"saved\n")


class SavedProof(CommandLine):
    """`verify` with the real checker and a proof written by hand, from start to finish.

    The old list denies everything and the new one permits everything, but the
    ticket asks only for TCP. UDP is the first traffic that changed without being
    asked for, so it is the witness.
    """

    def setUp(self):
        super().setUp()
        texts = {
            "old": b"ip access-list extended WEB\ndeny ip any any\n",
            "new": b"ip access-list extended WEB\npermit ip any any\n",
            "ticket": b"permit tcp any any\n",
        }
        self.files = [self.write(role, text) for role, text in texts.items()]
        self.records = ['["header",1,2,"check","WEB","ipv4-unfragmented-v1"]']
        for role, text in texts.items():
            digest = hashlib.sha256(text).hexdigest()
            self.records.append(f'["input","{role}",{len(text)},"{digest}"]')
        for protocol, asked in (("TCP", "true"), ("UDP", "false"), ("ICMP", "false"), ("OTHER", "false")):
            self.records.append(f'["root","{protocol}"]')
            self.records.append(f'["leaf",2,null,"deny",2,null,"permit",{asked}]')
        self.records += [
            '["witness","UNEXPECTED",17,0,0,0,2,null,"deny","deny",2,null,"permit"]',
            '["summary","UNEXPECTED",false,4,0,1]',
            '["end"]',
        ]

    def verify(self, records):
        proof = self.write("proof", "".join(f"{r}\n" for r in records).encode())
        out, err = io.TextIOWrapper(io.BytesIO()), io.TextIOWrapper(io.BytesIO())
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["verify", "check", *self.files, proof])
        return status, out.buffer.getvalue(), err.buffer.getvalue()

    def test_every_operation_is_verified_on_a_copy_without_the_engine(self):
        package = os.path.join(self.folder, "aclproof")
        shutil.copytree(os.path.join(REPO_ROOT, "aclproof"), package,
                        ignore=shutil.ignore_patterns("engine", "__pycache__"))
        self.assertNotIn("engine", os.listdir(package))

        def program(home, *arguments):
            command = [sys.executable, "-m", "aclproof", *arguments]
            result = subprocess.run(command, cwd=home, capture_output=True, timeout=30)
            return result.returncode, result.stdout, result.stderr

        proof = os.path.join(self.folder, "proof")
        old, new, ticket = self.files
        packet = self.write("packet", b"tcp 192.0.2.1 10.0.1.9 443\n")
        for status, operation, *files in (
            (1, "check", old, new, ticket), (1, "diff", old, new), (0, "decide", new, packet),
        ):
            with self.subTest(operation=operation):
                answer = program(REPO_ROOT, operation, *files, "--proof", proof)
                self.assertEqual(answer[0], status)
                self.assertEqual(program(self.folder, "verify", operation, *files, proof), answer)
                # The copy really has no engine: it cannot find an answer of its own.
                self.assertEqual(program(self.folder, operation, *files)[:2], (3, b""))

    def test_an_honest_proof_is_accepted(self):
        status, out, err = self.verify(self.records)
        self.assertEqual((status, err), (1, b""))
        self.assertEqual(
            out.decode().splitlines(),
            [
                "UNEXPECTED: traffic outside the ticket changed",
                "UNEXPECTED: udp 0.0.0.0 -> 0.0.0.0 port 0",
                "  not in the ticket: was denied by old line 2, now permitted by new line 2",
                "checked independently: 4 regions",
            ],
        )

    def test_a_forged_exact_verdict_is_rejected(self):
        forged = self.records[:12] + ['["summary","EXACT",false,4,0,0]', '["end"]']
        outcome = self.verify(forged)
        self.assertNoAnswer(outcome, 3, b"CHECK_FAILED proof:13:1 verification failed witness\n")

    def test_leaving_out_the_other_protocols_is_rejected(self):
        # Lines 11 and 12 are the OTHER root and its leaf. Without them a proof
        # would say nothing about 253 of the 256 protocols.
        outcome = self.verify(self.records[:10] + self.records[12:])
        self.assertNoAnswer(outcome, 3, b"CHECK_FAILED proof:11:1 verification failed coverage\n")


class BrokenOutput(unittest.TestCase):
    """An answer that cannot be delivered must not look like one, and never like a crash.

    Exit status 1 means "the change is wrong", which is also what Python uses for
    an uncaught error, so a crash here would be read as a verdict.
    """

    EXACT = ("check", "examples/old.acl", "examples/fixed.acl", "examples/ticket.txt")
    REFUSED = ("decide", "examples/broken/empty.acl", "examples/packet.txt")
    LOST = b"IO_ERROR request:1:1 cannot write answer\n"

    def run_program(self, *arguments, **streams):
        command = [sys.executable, "-m", "aclproof", *arguments]
        return subprocess.run(command, cwd=REPO_ROOT, timeout=30, **streams)

    def test_the_reader_has_gone(self):
        for arguments in (self.EXACT, ("--help",)):
            with self.subTest(arguments=arguments[0]):
                read_end, write_end = os.pipe()
                os.close(read_end)
                try:
                    result = self.run_program(
                        *arguments, stdout=write_end, stderr=subprocess.PIPE
                    )
                finally:
                    os.close(write_end)
                self.assertEqual((result.returncode, result.stderr), (2, self.LOST))

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs a full disk")
    def test_the_disk_is_full(self):
        with open("/dev/full", "wb") as full:
            result = self.run_program(*self.EXACT, stdout=full, stderr=subprocess.PIPE)
        self.assertEqual((result.returncode, result.stderr), (2, self.LOST))

    @unittest.skipUnless(os.name == "posix", "needs a pipe that does not wait")
    def test_a_full_pipe_that_does_not_wait_loses_the_answer_and_says_so(self):
        # Unbuffered, Python does not raise an error here. It returns how much was taken.
        for unbuffered in ("", "1"):
            for room in (0, 4096):
                with self.subTest(unbuffered=unbuffered, room=room):
                    read_end, write_end = os.pipe()
                    self.addCleanup(os.close, read_end)
                    self.addCleanup(os.close, write_end)
                    os.set_blocking(write_end, False)
                    with contextlib.suppress(BlockingIOError):
                        while True:
                            os.write(write_end, b"x" * 4096)
                    os.read(read_end, room)
                    result = self.run_program(
                        *self.EXACT, stdout=write_end, stderr=subprocess.PIPE,
                        env={**os.environ, "PYTHONUNBUFFERED": unbuffered},
                    )
                    expected = (0, b"") if room else (2, self.LOST)
                    self.assertEqual((result.returncode, result.stderr), expected)

    def test_an_output_that_takes_a_few_bytes_at_a_time_gets_all_of_them(self):
        class Slow(io.RawIOBase):
            taken = b""

            def writable(self):
                return True

            def write(self, data):
                self.taken += bytes(data[:7])
                return len(data[:7])

        for limit, worked in ((None, True), (21, False)):
            output = Slow()
            if limit is not None:
                real = output.write
                output.write = lambda data: None if len(output.taken) >= limit else real(data)
            stream = SimpleNamespace(flush=lambda: None, buffer=output, fileno=output.fileno)
            with self.subTest(limit=limit):
                self.assertEqual(cli._write(stream, "a verdict and its reasons\n"), worked)
                self.assertEqual(output.taken, b"a verdict and its reasons\n"[:limit])

    @unittest.skipUnless(os.name == "posix", "needs a POSIX shell")
    def test_an_output_is_closed(self):
        for arguments, closed, status, out, err in (
            (self.EXACT, ">&-", 2, b"", self.LOST),
            (self.REFUSED, "2>&-", 2, b"", b""),
            (self.EXACT, ">&- 2>&-", 2, b"", b""),
        ):
            with self.subTest(arguments=arguments[0], closed=closed):
                script = f'exec "$0" -m aclproof "$@" {closed}'
                result = subprocess.run(
                    ["sh", "-c", script, sys.executable, *arguments],
                    cwd=REPO_ROOT, capture_output=True, timeout=30,
                )
                self.assertEqual((result.returncode, result.stdout, result.stderr), (status, out, err))

    @unittest.skipUnless(os.name == "posix", "needs a POSIX shell")
    def test_an_answer_survives_a_closed_error_stream(self):
        # The warning has nowhere to go, but the answer does.
        script = 'exec "$0" -m aclproof decide examples/broken/host-bits.acl examples/packet.txt 2>&-'
        result = subprocess.run(
            ["sh", "-c", script, sys.executable], cwd=REPO_ROOT, capture_output=True, timeout=30
        )
        self.assertEqual((result.returncode, result.stdout[:7]), (0, b"PERMIT:"))


class OldPython(unittest.TestCase):
    """macOS installs Python 3.9 as `python3`, so the refusal itself must run there."""

    ENTRY = os.path.join(REPO_ROOT, "aclproof", "__main__.py")

    def test_the_entry_file_uses_only_old_syntax(self):
        with open(self.ENTRY, encoding="ascii") as stream:
            ast.parse(stream.read(), feature_version=(3, 7))

    def test_python_3_9_gets_one_clear_line(self):
        pretend = (
            "import runpy, sys; sys.version_info = (3, 9, 6, 'final', 0); "
            "runpy.run_module('aclproof', run_name='__main__')"
        )
        result = subprocess.run(
            [sys.executable, "-c", pretend], cwd=REPO_ROOT, capture_output=True, timeout=30
        )
        self.assertEqual((result.returncode, result.stdout), (3, b""))
        self.assertEqual(
            result.stderr,
            b"aclproof needs Python 3.10 or newer, and this is Python 3.9" + os.linesep.encode(),
        )


if __name__ == "__main__":
    unittest.main()
