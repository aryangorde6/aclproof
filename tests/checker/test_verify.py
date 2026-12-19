"""verify() against proofs written by hand from §4.4 and §4.5.

Every record below is a literal. Only lengths and digests are computed, with
hashlib over the same raw bytes the checker receives.
"""

import hashlib
from unittest import mock

from aclproof.checker import budget, verify
from tests.checker.support import HEADER, CheckerTestCase

DOMAIN = "ipv4-unfragmented-v1"


def header(operation):
    return f'["header",1,2,"{operation}","WEB","{DOMAIN}"]'


def inputs_of(inputs):
    return [
        f'["input","{role}",{len(data)},"{hashlib.sha256(data).hexdigest()}"]'
        for role, data in inputs.items()
    ]


def encode(records):
    return "".join(record + "\n" for record in records).encode("ascii")


class VerifyTestCase(CheckerTestCase):
    def assert_rejected(self, operation, inputs, proof, line, reason):
        found = self.refusal(verify, operation, inputs, proof)
        self.assertEqual(
            str(found), f"CHECK_FAILED proof:{line}:1 verification failed {reason}"
        )
        self.assertEqual(found.exit_status, 3)


class DecideTest(VerifyTestCase):
    # 192.0.2.1 = 3221225985 and 10.0.0.5 = 167772165. Line 2 matches TCP to
    # 10.0.0.5 port 443 before line 3 can.
    inputs = {
        "acl": HEADER + b"permit tcp any host 10.0.0.5 eq 443\ndeny ip any any\n",
        "packet": b"tcp 192.0.2.1 10.0.0.5 443\n",
    }

    def records(self):
        return [
            header("decide"),
            *inputs_of(self.inputs),
            '["point",6,3221225985,167772165,443,2,null,"permit"]',
            '["summary","PERMIT",null,0,0,0]',
            '["end"]',
        ]

    def replaced(self, line, record):
        records = self.records()
        records[line - 1] = record
        return encode(records)

    def rejects(self, proof, line, reason):
        self.assert_rejected("decide", self.inputs, proof, line, reason)

    def test_accepts_one_point(self):
        result = verify("decide", self.inputs, encode(self.records()))
        self.assertEqual(result.operation, "decide")
        self.assertEqual(result.verdict, "PERMIT")
        self.assertEqual(result.exit_status, 0)
        self.assertIsNone(result.already_satisfied)
        self.assertEqual(
            result.point, (6, 3221225985, 167772165, 443, 2, None, "permit")
        )
        self.assertEqual(result.witnesses, ())
        self.assertEqual(result.warnings, ())
        self.assertEqual(result.leaf_count, 0)

    def test_accepts_implicit_deny(self):
        inputs = {
            "acl": HEADER + b"permit tcp any any eq 80\n",
            "packet": b"icmp 0.0.0.1 0.0.0.2\n",
        }
        proof = encode([
            header("decide"),
            *inputs_of(inputs),
            '["point",1,1,2,null,0,null,"deny"]',
            '["summary","DENY",null,0,0,0]',
            '["end"]',
        ])
        result = verify("decide", inputs, proof)
        self.assertEqual((result.verdict, result.exit_status), ("DENY", 0))
        self.assertEqual(result.point, (1, 1, 2, None, 0, None, "deny"))

    def test_protocols_without_a_keyword_match_only_ip(self):
        rules = b"permit tcp any any\npermit udp any any\npermit icmp any any\n"
        for protocol in (0, 2, 47, 255):
            for last, winner, verdict in (
                (b"", '0,null,"deny"', "DENY"),
                (b"permit ip any any\n", '5,null,"permit"', "PERMIT"),
            ):
                inputs = {
                    "acl": HEADER + rules + last,
                    "packet": f"{protocol} 0.0.0.1 0.0.0.2\n".encode(),
                }
                proof = encode([
                    header("decide"),
                    *inputs_of(inputs),
                    f'["point",{protocol},1,2,null,{winner}]',
                    f'["summary","{verdict}",null,0,0,0]',
                    '["end"]',
                ])
                with self.subTest(protocol=protocol, verdict=verdict):
                    self.assertEqual(verify("decide", inputs, proof).verdict, verdict)

    def test_masked_range_is_printed_in_dotted_decimal(self):
        # 1.2.3.5 with wildcard 0.0.0.1 covers 1.2.3.4 = 16909060 and 1.2.3.5.
        inputs = {
            "acl": HEADER + b"deny ip any 1.2.3.5 0.0.0.1\n",
            "packet": b"icmp 0.0.0.0 1.2.3.4\n",
        }
        proof = encode([
            header("decide"),
            *inputs_of(inputs),
            '["point",1,0,16909060,null,2,null,"deny"]',
            '["warning","acl",2,13,"MASKED_ADDRESS","destination",16909060,16909061]',
            '["summary","DENY",null,0,1,0]',
            '["end"]',
        ])
        detail = "destination matches 1.2.3.4 through 1.2.3.5"
        self.assertEqual(
            verify("decide", inputs, proof).warnings,
            (("MASKED_ADDRESS", "acl", 2, 13, detail),),
        )

    def test_hand_check_for_remarks(self):
        # SPEC §4.5: the numbered remarks on lines 2 and 3 never win.
        numbered = (
            HEADER + b"10 remark permit ip any any\n10 remark x\n10 deny ip any any\n"
        )
        unnumbered = numbered.replace(b"10 deny", b"deny")
        packet = b"tcp 0.0.0.1 0.0.0.2 80\n"
        proofs = []
        for acl, seq in ((numbered, "10"), (unnumbered, "null")):
            inputs = {"acl": acl, "packet": packet}
            proof = encode([
                header("decide"),
                *inputs_of(inputs),
                f'["point",6,1,2,80,4,{seq},"deny"]',
                '["summary","DENY",null,0,0,0]',
                '["end"]',
            ])
            self.assertEqual(verify("decide", inputs, proof).verdict, "DENY")
            proofs.append(proof)

        # A proof for the original bytes cannot certify the edited file.
        self.assert_rejected(
            "decide", {"acl": unnumbered, "packet": packet}, proofs[0], 2, "binding"
        )
        without_decision = numbered[: numbered.index(b"10 deny")]
        found = self.refusal(
            verify, "decide", {"acl": without_decision, "packet": packet}, proofs[0]
        )
        self.assertEqual(
            str(found), "EMPTY_ACL acl:4:1 expected at least one decision"
        )

    def test_format(self):
        for record in (
            '["point",6,3221225985,167772165,443,2,null]',  # arity
            '["point",true,3221225985,167772165,443,2,null,"permit"]',  # boolean
            '["point",6,3221225985,167772165,443,2,null,null]',  # null action
            '["point",6,3221225985,167772165,"443",2,null,"permit"]',
            '["point",06,3221225985,167772165,443,2,null,"permit"]',  # padding
            '["point",-6,3221225985,167772165,443,2,null,"permit"]',
            '["point",+6,3221225985,167772165,443,2,null,"permit"]',
            '["point",6,-0,167772165,443,2,null,"permit"]',  # zero has no sign
            '["point",6,00,167772165,443,2,null,"permit"]',
            '["point",6,NaN,167772165,443,2,null,"permit"]',
            '["point",6.0,3221225985,167772165,443,2,null,"permit"]',
            '["point",6e0,3221225985,167772165,443,2,null,"permit"]',
            '["point",6,32212259850,167772165,443,2,null,"permit"]',  # 11 digits
            '["point",6, 3221225985,167772165,443,2,null,"permit"]',  # whitespace
            '["point",[6],3221225985,167772165,443,2,null,"permit"]',  # nesting
            '["poin\\u0074",6,3221225985,167772165,443,2,null,"permit"]',  # escape
            '["point",6,3221225985,167772165,443,2,null,"permit"]\r',
            '["point",6,3221225985,167772165,443,2,null,"permit"] ',
            '["line",6,3221225985,167772165,443,2,null,"permit"]',  # unknown kind
            '{"point":6}',
            "[]",
            "",
            '["point","' + "x" * 600 + '"]',
            "[" * 100,
        ):
            with self.subTest(record=record[:60]):
                self.rejects(self.replaced(4, record), 4, "format")

    def test_type_of_every_field(self):
        # One well-formed record of each kind, with the §4.4 type of each field:
        # S string, U unsigned, B boolean, and ? where null is allowed too.
        values = {"S": '"x"', "U": "7", "B": "true", "null": "null"}
        for kind, types in (
            ("header", "U U S S S"),
            ("input", "S U S"),
            ("root", "S"),
            ("split", "S U"),
            ("leaf", "U U? S U U? S B?"),
            ("point", "U U U U? U U? S"),
            ("warning", "S U U S S U? U?"),
            ("witness", "S U U U U? U U? S S U U? S"),
            ("summary", "S B? U U U"),
            ("end", ""),
        ):
            types = types.split()
            good = [f'"{kind}"', *(values[name[0]] for name in types)]
            # Line 4 is the place of the point. Form is checked before place, so
            # a well-formed record of another kind is coverage there.
            reason = "binding" if kind == "point" else "coverage"
            self.rejects(self.replaced(4, f"[{','.join(good)}]"), 4, reason)
            self.rejects(self.replaced(4, f"[{','.join([*good, '7'])}]"), 4, "format")
            for position, name in enumerate(types, start=1):
                for given, value in values.items():
                    if given == name[0]:
                        continue
                    allowed = given == "null" and name.endswith("?")
                    record = f"[{','.join([*good[:position], value, *good[position + 1:]])}]"
                    with self.subTest(record=record):
                        self.rejects(
                            self.replaced(4, record), 4, reason if allowed else "format"
                        )

    def test_record_length_limit(self):
        # Both records are well formed. Only the longer one is over 512 bytes,
        # so the shorter one gets as far as the name comparison.
        padding = 512 - len(header("decide"))
        for extra, reason in ((0, "binding"), (1, "format")):
            record = header("decide").replace("WEB", "WEB" + "x" * (padding + extra))
            self.assertEqual(len(record), 512 + extra)
            self.rejects(self.replaced(1, record), 1, reason)

    def test_non_ascii_byte_is_format(self):
        proof = encode(self.records()).replace(b'"permit"', b'"permi\xc5\xa5"')
        self.rejects(proof, 4, "format")

    def test_missing_final_newline_is_format(self):
        self.rejects(encode(self.records())[:-1], 6, "format")
        # Nor may anything stand in its place.
        self.rejects(encode(self.records())[:-1] + b" ", 6, "format")
        self.rejects(encode(self.records())[:-1] + b"\r", 6, "format")

    def test_truncation_and_trailing_records_are_coverage(self):
        self.rejects(b"", 1, "coverage")
        self.rejects(encode(self.records()[:-1]), 6, "coverage")
        self.rejects(encode(self.records() + ['["end"]']), 7, "coverage")
        # Syntax is checked before position, so trailing junk is format.
        self.rejects(encode(self.records() + ["junk"]), 7, "format")

    def test_header_and_input_binding(self):
        acl = self.inputs["acl"]
        digest = hashlib.sha256(acl).hexdigest()
        for line, record in (
            (1, header("diff")),
            (1, header("decide").replace('"header",1', '"header",2')),
            (1, header("decide").replace("1,2", "1,1")),
            (1, header("decide").replace("WEB", "web")),
            (1, header("decide").replace("-v1", "-v2")),
            (2, f'["input","old",{len(acl)},"{digest}"]'),
            (2, f'["input","acl",{len(acl) + 1},"{digest}"]'),
            (2, f'["input","acl",{len(acl)},"{digest.upper()}"]'),
        ):
            with self.subTest(record=record):
                self.rejects(self.replaced(line, record), line, "binding")

    def test_point_header_is_binding_and_point_result_is_winner(self):
        for record, reason in (
            ('["point",17,3221225985,167772165,443,2,null,"permit"]', "binding"),
            ('["point",6,3221225986,167772165,443,2,null,"permit"]', "binding"),
            ('["point",6,3221225985,167772165,null,2,null,"permit"]', "binding"),
            ('["point",6,3221225985,167772165,443,3,null,"deny"]', "winner"),
            ('["point",6,3221225985,167772165,443,2,10,"permit"]', "winner"),
            ('["point",6,3221225985,167772165,443,2,null,"deny"]', "winner"),
        ):
            with self.subTest(record=record):
                self.rejects(self.replaced(4, record), 4, reason)

    def test_summary(self):
        for record in (
            '["summary","DENY",null,0,0,0]',
            '["summary","PERMIT",false,0,0,0]',
            '["summary","PERMIT",null,1,0,0]',
            '["summary","PERMIT",null,0,1,0]',
            '["summary","PERMIT",null,0,0,1]',
        ):
            with self.subTest(record=record):
                self.rejects(self.replaced(5, record), 5, "summary")


class TwoWriterHandCheckTest(VerifyTestCase):
    """SPEC §4.5, the first worked example: four unsplit roots."""

    inputs = {
        "old": HEADER + b"deny ip any any\n",
        "new": HEADER + b"permit ip any any\n",
        "ticket": b"permit tcp any any\n",
    }
    witness = '["witness","UNEXPECTED",17,0,0,0,2,null,"deny","deny",2,null,"permit"]'

    def records(self):
        inside = '["leaf",2,null,"deny",2,null,"permit",true]'
        outside = '["leaf",2,null,"deny",2,null,"permit",false]'
        return [
            header("check"),  # 1
            *inputs_of(self.inputs),  # 2 to 4
            '["root","TCP"]', inside,  # 5, 6
            '["root","UDP"]', outside,  # 7, 8
            '["root","ICMP"]', outside,  # 9, 10
            '["root","OTHER"]', outside,  # 11, 12
            self.witness,  # 13
            '["summary","UNEXPECTED",false,4,0,1]',  # 14
            '["end"]',  # 15
        ]  # fmt: skip

    def rejects(self, records, line, reason):
        self.assert_rejected("check", self.inputs, encode(records), line, reason)

    def replaced(self, line, record):
        records = self.records()
        records[line - 1] = record
        return records

    def test_accepted(self):
        result = verify("check", self.inputs, encode(self.records()))
        self.assertEqual(result.verdict, "UNEXPECTED")
        self.assertEqual(result.exit_status, 1)
        self.assertIs(result.already_satisfied, False)
        self.assertEqual(result.leaf_count, 4)
        self.assertEqual(result.warnings, ())
        self.assertIsNone(result.point)
        self.assertEqual(
            result.witnesses,
            (("UNEXPECTED", 17, 0, 0, 0, 2, None, "deny", "deny", 2, None, "permit"),),
        )

    def test_dropping_other_is_coverage(self):
        records = self.records()
        del records[10:12]
        self.rejects(records, 11, "coverage")

    def test_roots_out_of_order_are_coverage(self):
        self.rejects(self.replaced(5, '["root","UDP"]'), 5, "coverage")

    def test_extra_leaf_is_coverage(self):
        records = self.records()
        records.insert(12, records[11])
        self.rejects(records, 13, "coverage")

    def test_false_winner(self):
        for leaf in (
            '["leaf",2,null,"permit",2,null,"permit",true]',
            '["leaf",2,null,"deny",2,null,"deny",true]',
            '["leaf",2,null,"deny",0,null,"deny",true]',
            '["leaf",2,null,"deny",2,10,"permit",true]',
            '["leaf",1,null,"deny",2,null,"permit",true]',
        ):
            with self.subTest(leaf=leaf):
                self.rejects(self.replaced(6, leaf), 6, "winner")

    def test_false_membership(self):
        for line, bit in ((6, "false"), (6, "null"), (8, "true")):
            with self.subTest(line=line, bit=bit):
                leaf = f'["leaf",2,null,"deny",2,null,"permit",{bit}]'
                self.rejects(self.replaced(line, leaf), line, "membership")

    def test_hidden_finding(self):
        # The producer claims a clean change and leaves the witness out.
        records = self.records()
        del records[12]
        records[12] = '["summary","EXACT",false,4,0,0]'
        self.rejects(records, 13, "witness")

    def test_wrong_or_surplus_witness(self):
        for witness in (
            self.witness.replace("UNEXPECTED", "MISSING"),
            self.witness.replace("17,0,0,0", "17,0,0,1"),
            self.witness.replace("17,0,0,0", "1,0,0,null"),
            self.witness.replace('"deny","deny"', '"deny","permit"'),
        ):
            with self.subTest(witness=witness):
                self.rejects(self.replaced(13, witness), 13, "witness")
        records = self.records()
        records.insert(13, self.witness)
        self.rejects(records, 14, "witness")

    def test_wrong_summary(self):
        for summary in (
            '["summary","EXACT",false,4,0,1]',
            '["summary","UNEXPECTED",true,4,0,1]',
            '["summary","UNEXPECTED",null,4,0,1]',
            '["summary","UNEXPECTED",false,5,0,1]',
            '["summary","UNEXPECTED",false,4,1,1]',
            '["summary","UNEXPECTED",false,4,0,0]',
        ):
            with self.subTest(summary=summary):
                self.rejects(self.replaced(14, summary), 14, "summary")

    def test_surplus_warning(self):
        records = self.records()
        records.insert(12, '["warning","new",2,19,"LOGGING_IGNORED","log",null,null]')
        self.rejects(records, 13, "warning")


class SplitTest(VerifyTestCase):
    """New permits only sources from 128.0.0.0 = 2147483648 upward."""

    inputs = {
        "old": HEADER + b"deny ip any any\n",
        "new": HEADER + b"permit ip 128.0.0.0 127.255.255.255 any\n",
    }

    def records(self):
        tree = [
            '["split","src",2147483648]',
            '["leaf",2,null,"deny",0,null,"deny",null]',
            '["leaf",2,null,"deny",2,null,"permit",null]',
        ]
        return [
            header("diff"),  # 1
            *inputs_of(self.inputs),  # 2, 3
            '["root","TCP"]', *tree,  # 4 to 7
            '["root","UDP"]', *tree,  # 8 to 11
            '["root","ICMP"]', *tree,  # 12 to 15
            '["root","OTHER"]', *tree,  # 16 to 19
            '["witness","OPENED",6,2147483648,0,0,'
            '2,null,"deny","deny",2,null,"permit"]',  # 20
            '["summary","CHANGED",null,8,0,1]',  # 21
            '["end"]',  # 22
        ]  # fmt: skip

    def rejects(self, records, line, reason):
        self.assert_rejected("diff", self.inputs, encode(records), line, reason)

    def test_accepted(self):
        result = verify("diff", self.inputs, encode(self.records()))
        self.assertEqual((result.verdict, result.exit_status), ("CHANGED", 1))
        self.assertIsNone(result.already_satisfied)
        self.assertEqual(result.leaf_count, 8)
        self.assertEqual(result.witnesses[0][:5], ("OPENED", 6, 2147483648, 0, 0))

    def test_cut_one_off_is_a_partial_winner(self):
        # Cut one low: address 2147483647 is in the high box but not in the rule.
        records = self.records()
        records[4] = '["split","src",2147483647]'
        self.rejects(records, 7, "winner")
        # Cut one high: the rule reaches the last address of the low box.
        records[4] = '["split","src",2147483649]'
        self.rejects(records, 6, "winner")

    def test_bad_cuts_are_coverage(self):
        for line, split in (
            (5, '["split","src",0]'),
            (5, '["split","src",4294967296]'),
            (5, '["split","dport",0]'),
            (5, '["split","dport",65536]'),
            (5, '["split","sport",80]'),
            (13, '["split","dport",80]'),  # ICMP has no port axis
        ):
            with self.subTest(split=split):
                records = self.records()
                records[line - 1] = split
                self.rejects(records, line, "coverage")

    def test_missing_child_is_coverage(self):
        records = self.records()
        del records[6]
        self.rejects(records, 7, "coverage")

    def test_bit_on_diff_is_membership(self):
        records = self.records()
        records[5] = records[5].replace("null]", "false]")
        self.rejects(records, 6, "membership")


class NestedSplitTest(VerifyTestCase):
    """New permits TCP to destinations 128.0.0.0 and up, on ports 0 to 1023."""

    inputs = {
        "old": HEADER + b"deny ip any any\n",
        "new": HEADER + b"permit tcp any 128.0.0.0 127.255.255.255 range 0 1023\n",
    }
    quiet = '["leaf",2,null,"deny",0,null,"deny",null]'
    open = '["leaf",2,null,"deny",2,null,"permit",null]'

    def records(self, cut=2147483648):
        return [
            header("diff"),  # 1
            *inputs_of(self.inputs),  # 2, 3
            '["root","TCP"]',  # 4
            '["split","dport",1024]',  # 5
            f'["split","dst",{cut}]',  # 6: ports 0 to 1023
            self.quiet,  # 7: low destinations
            self.open,  # 8: high destinations
            self.quiet,  # 9: ports 1024 and up
            '["root","UDP"]', self.quiet,  # 10, 11
            '["root","ICMP"]', self.quiet,  # 12, 13
            '["root","OTHER"]', self.quiet,  # 14, 15
            '["witness","OPENED",6,0,2147483648,0,'
            '2,null,"deny","deny",2,null,"permit"]',  # 16
            '["summary","CHANGED",null,6,0,1]',  # 17
            '["end"]',  # 18
        ]  # fmt: skip

    def rejects(self, records, line, reason):
        self.assert_rejected("diff", self.inputs, encode(records), line, reason)

    def test_destination_split_inside_a_port_split(self):
        result = verify("diff", self.inputs, encode(self.records()))
        self.assertEqual((result.verdict, result.leaf_count), ("CHANGED", 6))
        self.assertEqual(result.witnesses[0][:5], ("OPENED", 6, 0, 2147483648, 0))

    def test_destination_cut_one_off(self):
        self.rejects(self.records(cut=2147483647), 8, "winner")
        self.rejects(self.records(cut=2147483649), 7, "winner")

    def test_destination_cut_at_or_past_an_end(self):
        for cut in (0, 4294967296):
            self.rejects(self.records(cut=cut), 6, "coverage")

    def test_second_cut_must_lie_inside_the_box_already_cut(self):
        # After a cut at 100 the low box is [0, 100) and the high one [100, end).
        for axis, end in (("src", 2**32), ("dst", 2**32), ("dport", 2**16)):
            start = [
                header("diff"), *inputs_of(self.inputs), '["root","TCP"]',
                f'["split","{axis}",100]',  # 5
            ]  # fmt: skip
            for cut in (0, 100, 101):
                with self.subTest(axis=axis, side="low", cut=cut):
                    records = start + [f'["split","{axis}",{cut}]']
                    self.rejects(records, 6, "coverage")
            # Split the low box down to valid leaves, then cut the high box.
            low_box = {
                "src": ['["split","dport",1024]', '["split","dst",2147483648]',
                        self.quiet, self.open, self.quiet],
                "dst": [self.quiet],
                "dport": ['["split","dst",2147483648]', self.quiet, self.open],
            }[axis]  # fmt: skip
            for cut in (99, 100, end):
                with self.subTest(axis=axis, side="high", cut=cut):
                    records = start + low_box + [f'["split","{axis}",{cut}]']
                    self.rejects(records, 6 + len(low_box), "coverage")


class ClosingOrderTest(VerifyTestCase):
    """Warnings, witnesses, summary, end: what each misplacement reports."""

    # "deny ip any any " is 16 bytes, so log is at column 17.
    inputs = {
        "old": HEADER + b"deny ip any any log\n",
        "new": HEADER + b"permit ip any any\n",
    }
    warning = '["warning","old",2,17,"LOGGING_IGNORED","log",null,null]'
    witness = '["witness","OPENED",6,0,0,0,2,null,"deny","deny",2,null,"permit"]'
    summary = '["summary","CHANGED",null,4,1,1]'
    end = '["end"]'

    def proof(self, *closing):
        leaf = '["leaf",2,null,"deny",2,null,"permit",null]'
        roots = ("TCP", "UDP", "ICMP", "OTHER")
        tree = [item for root in roots for item in (f'["root","{root}"]', leaf)]
        # Header, two inputs and eight tree records: closing starts at line 12.
        return encode([header("diff"), *inputs_of(self.inputs), *tree, *closing])

    def test_accepted_order(self):
        proof = self.proof(self.warning, self.witness, self.summary, self.end)
        self.assertEqual(verify("diff", self.inputs, proof).verdict, "CHANGED")

    def test_misplaced_records(self):
        warning, witness, summary, end = (
            self.warning, self.witness, self.summary, self.end,
        )  # fmt: skip
        leaf = '["leaf",2,null,"deny",2,null,"permit",null]'
        for closing, line, reason in (
            # A later section starts while something is still due.
            ((witness, warning, summary, end), 12, "warning"),
            ((summary, warning, witness, end), 12, "warning"),
            ((warning, summary, witness, end), 13, "witness"),
            # One too many of a kind.
            ((warning, warning, witness, summary, end), 13, "warning"),
            ((warning, witness, witness, summary, end), 14, "witness"),
            ((warning, witness, summary, summary, end), 15, "summary"),
            ((warning, witness, summary, summary), 15, "summary"),
            # A record of a section that is already closed, or of no section.
            ((warning, witness, warning, summary, end), 14, "coverage"),
            ((warning, witness, summary, warning, end), 15, "coverage"),
            ((warning, witness, summary, witness, end), 15, "coverage"),
            ((leaf, warning, witness, summary, end), 12, "coverage"),
            ((warning, leaf, witness, summary, end), 13, "coverage"),
            ((end,), 12, "coverage"),
            ((warning, end), 13, "coverage"),
            ((warning, witness, end), 14, "coverage"),
            # Ending early is coverage even with a record still due.
            ((), 12, "coverage"),
            ((warning,), 13, "coverage"),
            ((warning, witness, summary), 15, "coverage"),
            # After end, every extra record is coverage, a summary too.
            ((warning, witness, summary, end, summary), 16, "coverage"),
        ):
            with self.subTest(closing=closing):
                self.assert_rejected(
                    "diff", self.inputs, self.proof(*closing), line, reason
                )


class FarEdgeTest(VerifyTestCase):
    """A leaf may not be judged by its lower corner alone (§4.5)."""

    def unsplit(self, inputs, leaf):
        roots = ("TCP", "UDP", "ICMP", "OTHER")
        tree = [item for root in roots for item in (f'["root","{root}"]', leaf)]
        return encode([
            header("diff"),
            *inputs_of(inputs),
            *tree,
            '["summary","UNCHANGED",null,4,0,0]',
            '["end"]',
        ])

    def test_rule_on_one_edge_of_one_axis(self):
        # Each rule touches the whole-space leaf only at its first or last
        # value, so neither "no rule matches" nor "line 2 wins" is true of it.
        old = HEADER + b"deny ip any any\n"
        for rule in (
            b"permit ip host 0.0.0.0 any\n",
            b"permit ip host 255.255.255.255 any\n",
            b"permit ip any host 0.0.0.0\n",
            b"permit ip any host 255.255.255.255\n",
            b"permit tcp any any eq 0\n",
            b"permit tcp any any eq 65535\n",
        ):
            for claim in ('0,null,"deny"', '2,null,"permit"'):
                with self.subTest(rule=rule, claim=claim):
                    inputs = {"old": old, "new": HEADER + rule}
                    leaf = f'["leaf",2,null,"deny",{claim},null]'
                    proof = self.unsplit(inputs, leaf)
                    self.assert_rejected("diff", inputs, proof, 5, "winner")

    def test_partial_first_match_is_rejected_even_when_actions_agree(self):
        new = HEADER + b"deny ip host 255.255.255.255 any\ndeny ip any any\n"
        inputs = {"old": HEADER + b"deny ip any any\n", "new": new}
        proof = self.unsplit(inputs, '["leaf",2,null,"deny",3,null,"deny",null]')
        self.assert_rejected("diff", inputs, proof, 5, "winner")


class FindingsTest(VerifyTestCase):
    def test_both_check_findings(self):
        # The ticket asks for port 443 and the change opened port 80 instead.
        inputs = {
            "old": HEADER + b"deny ip any any\n",
            "new": HEADER + b"permit tcp any any eq 80\n",
            "ticket": b"permit tcp any any eq 443\n",
        }
        quiet = '["leaf",2,null,"deny",0,null,"deny",false]'
        missing = '["witness","MISSING",6,0,0,443,2,null,"deny","permit",0,null,"deny"]'
        opened = '["witness","UNEXPECTED",6,0,0,80,2,null,"deny","deny",2,null,"permit"]'
        records = [
            header("check"),  # 1
            *inputs_of(inputs),  # 2 to 4
            '["root","TCP"]',  # 5
            '["split","dport",80]', quiet,  # 6, 7: ports 0 to 79
            '["split","dport",81]',  # 8
            '["leaf",2,null,"deny",2,null,"permit",false]',  # 9: port 80
            '["split","dport",443]', quiet,  # 10, 11: ports 81 to 442
            '["split","dport",444]',  # 12
            '["leaf",2,null,"deny",0,null,"deny",true]',  # 13: port 443
            quiet,  # 14: ports 444 to 65535
            '["root","UDP"]', quiet,  # 15, 16
            '["root","ICMP"]', quiet,  # 17, 18
            '["root","OTHER"]', quiet,  # 19, 20
            missing, opened,  # 21, 22
            '["summary","MISSING+UNEXPECTED",false,8,0,2]',  # 23
            '["end"]',  # 24
        ]  # fmt: skip
        result = verify("check", inputs, encode(records))
        self.assertEqual(result.verdict, "MISSING+UNEXPECTED")
        self.assertEqual(result.exit_status, 1)
        self.assertEqual([item[0] for item in result.witnesses],
                         ["MISSING", "UNEXPECTED"])

        swapped = records[:20] + [opened, missing] + records[22:]
        self.assert_rejected("check", inputs, encode(swapped), 21, "witness")
        one_sided = records[:21] + ['["summary","MISSING",false,8,0,1]', '["end"]']
        self.assert_rejected("check", inputs, encode(one_sided), 22, "witness")

        # A leaf that the ticket covers only in part has no valid bit.
        for bit in ("true", "false"):
            partial = records[:11] + [
                f'["leaf",2,null,"deny",0,null,"deny",{bit}]'
            ] + records[14:]
            self.assert_rejected("check", inputs, encode(partial), 12, "membership")

    def test_exact_already_satisfied_with_warnings(self):
        # log is at column 19; the ticket source is at column 12 and its
        # all-ones wildcard clears every bit of 1.2.3.4.
        acl = HEADER + b"permit ip any any log\n"
        inputs = {
            "old": acl,
            "new": acl,
            "ticket": b"permit tcp 1.2.3.4 255.255.255.255 any\n",
        }
        leaf = '["leaf",2,null,"permit",2,null,"permit",{}]'
        records = [
            header("check"),
            *inputs_of(inputs),
            '["root","TCP"]', leaf.format("true"),
            '["root","UDP"]', leaf.format("false"),
            '["root","ICMP"]', leaf.format("false"),
            '["root","OTHER"]', leaf.format("false"),
            '["warning","old",2,19,"LOGGING_IGNORED","log",null,null]',  # 13
            '["warning","new",2,19,"LOGGING_IGNORED","log",null,null]',  # 14
            '["warning","ticket",1,12,"MASKED_ADDRESS","source",0,4294967295]',  # 15
            '["summary","EXACT",true,4,3,0]',
            '["end"]',
        ]  # fmt: skip
        result = verify("check", inputs, encode(records))
        self.assertEqual((result.verdict, result.exit_status), ("EXACT", 0))
        self.assertIs(result.already_satisfied, True)
        self.assertEqual(
            result.warnings,
            (
                ("LOGGING_IGNORED", "old", 2, 19, "log excluded from decision"),
                ("LOGGING_IGNORED", "new", 2, 19, "log excluded from decision"),
                ("MASKED_ADDRESS", "ticket", 1, 12,
                 "source matches 0.0.0.0 through 255.255.255.255"),
            ),
        )
        # The last warning left out is noticed at the summary, now record 15.
        absent = records[:14] + records[15:]
        self.assert_rejected("check", inputs, encode(absent), 15, "warning")
        # A record that can never follow the trees is out of order, not absent.
        early_end = records[:14] + ['["end"]']
        self.assert_rejected("check", inputs, encode(early_end), 15, "coverage")
        wrong = records[:14] + [records[14].replace(",0,", ",1,")] + records[15:]
        self.assert_rejected("check", inputs, encode(wrong), 15, "warning")

    def test_witnesses_without_a_port(self):
        implicit = '["leaf",0,null,"deny",0,null,"deny",null]'
        inputs = {
            "old": HEADER + b"permit icmp any any\n",
            "new": HEADER + b"deny icmp any any\n",
        }
        closed = encode([
            header("diff"),
            *inputs_of(inputs),
            '["root","TCP"]', implicit,
            '["root","UDP"]', implicit,
            '["root","ICMP"]', '["leaf",2,null,"permit",2,null,"deny",null]',
            '["root","OTHER"]', implicit,
            '["witness","CLOSED",1,0,0,null,2,null,"permit","permit",2,null,"deny"]',
            '["summary","CHANGED",null,4,0,1]',
            '["end"]',
        ])  # fmt: skip
        self.assertEqual(verify("diff", inputs, closed).verdict, "CHANGED")

        rules = b"permit tcp any any\npermit udp any any\npermit icmp any any\n"
        inputs = {"old": HEADER + rules, "new": HEADER + rules + b"permit ip any any\n"}
        same = '["leaf",{0},null,"permit",{0},null,"permit",null]'
        opened = encode([
            header("diff"),
            *inputs_of(inputs),
            '["root","TCP"]', same.format(2),
            '["root","UDP"]', same.format(3),
            '["root","ICMP"]', same.format(4),
            '["root","OTHER"]', '["leaf",0,null,"deny",5,null,"permit",null]',
            '["witness","OPENED",47,0,0,null,0,null,"deny","deny",5,null,"permit"]',
            '["summary","CHANGED",null,4,0,1]',
            '["end"]',
        ])  # fmt: skip
        self.assertEqual(verify("diff", inputs, opened).witnesses[0][1], 47)


class LongListTest(VerifyTestCase):
    """The longest list allowed: 4,096 decisions, and only the last one matters."""

    def test_last_rule_cannot_be_hidden(self):
        # Line 2 denies UDP, 4,094 UDP lines never match, and line 4097 permits
        # TCP. The new list denies everything, so TCP is closed.
        udp = b"".join(b"permit udp any any eq %d\n" % port for port in range(4094))
        rules = b"deny udp any any\n" + udp + b"permit tcp any any\n"
        inputs = {"old": HEADER + rules, "new": HEADER + b"deny ip any any\n"}
        implicit = '["leaf",0,null,"deny",2,null,"deny",null]'

        def proof(tcp_leaf, *closing):
            return encode([
                header("diff"),
                *inputs_of(inputs),
                '["root","TCP"]', tcp_leaf,
                '["root","UDP"]', '["leaf",2,null,"deny",2,null,"deny",null]',
                '["root","ICMP"]', implicit,
                '["root","OTHER"]', implicit,
                *closing,
                '["end"]',
            ])  # fmt: skip

        honest = proof(
            '["leaf",4097,null,"permit",2,null,"deny",null]',
            '["witness","CLOSED",6,0,0,0,4097,null,"permit","permit",2,null,"deny"]',
            '["summary","CHANGED",null,4,0,1]',
        )
        self.assertEqual(verify("diff", inputs, honest).verdict, "CHANGED")
        hidden = proof(implicit, '["summary","UNCHANGED",null,4,0,0]')
        self.assert_rejected("diff", inputs, hidden, 5, "winner")


class LimitTest(VerifyTestCase):
    inputs = {"old": HEADER + b"deny ip any any\n", "new": HEADER + b"deny ip any any\n"}

    def assert_exhausted(self, proof, expected, **kwargs):
        found = self.refusal(verify, "diff", self.inputs, proof, **kwargs)
        self.assertEqual(str(found), f"INDETERMINATE {expected} exceeded")
        self.assertEqual(found.exit_status, 3)

    def test_proof_bytes(self):
        self.assert_exhausted(b"\n" * 4_194_305, "proof:4194305:1 limit proof_bytes")
        # One byte less is allowed, so the proof is read and its first line fails.
        self.assert_rejected("diff", self.inputs, b"\n" * 4_194_304, 1, "format")

    def test_leaves(self):
        # Four boxes are open from the start and each split adds one, so split
        # 19997 would open box 20001. The first split is record 5.
        cuts = [f'["split","src",{cut}]' for cut in range(30_000, 0, -1)]
        proof = encode(
            [header("diff"), *inputs_of(self.inputs), '["root","TCP"]', *cuts]
        )
        self.assert_exhausted(proof, "proof:20001:1 limit leaves")

    def test_the_last_leaf_allowed(self):
        # Four boxes and 19,996 cuts make exactly 20,000 leaves. Each cut takes
        # one address off the top, so its high side is a leaf of its own.
        cuts = [f'["split","src",{cut}]' for cut in range(4_294_967_295, 4_294_947_299, -1)]
        leaf = '["leaf",2,null,"deny",2,null,"deny",null]'
        self.assertEqual(len(cuts), 19_996)
        rest = [item for root in ("UDP", "ICMP", "OTHER") for item in (f'["root","{root}"]', leaf)]
        proof = encode([
            header("diff"), *inputs_of(self.inputs),
            '["root","TCP"]', *cuts, *[leaf] * 19_997, *rest,
            '["summary","UNCHANGED",null,20000,0,0]', '["end"]',
        ])  # fmt: skip
        self.assertEqual(verify("diff", self.inputs, proof).leaf_count, 20_000)

    def test_comparisons(self):
        # Each leaf costs one lookup and one examined rule per list, so four
        # leaves cost 4 * 4 = 16. Line 11 is the last leaf.
        roots = ("TCP", "UDP", "ICMP", "OTHER")
        leaf = '["leaf",2,null,"deny",2,null,"deny",null]'
        tree = [item for root in roots for item in (f'["root","{root}"]', leaf)]
        proof = encode([
            header("diff"), *inputs_of(self.inputs), *tree,
            '["summary","UNCHANGED",null,4,0,0]', '["end"]',
        ])  # fmt: skip
        with mock.patch.object(budget, "MAX_COMPARISONS", 16):
            self.assertEqual(verify("diff", self.inputs, proof).verdict, "UNCHANGED")
        with mock.patch.object(budget, "MAX_COMPARISONS", 15):
            self.assert_exhausted(proof, "proof:11:1 limit comparisons")

    def test_ticket_and_replay_count_as_comparisons(self):
        # Testing a leaf or a packet against the ticket counts as one comparison.
        # Four leaves cost 4 each as above, plus one ticket test each: 20. The
        # witness replay tests one old rule, one new rule and the ticket: 23.
        # Line 12 is the last leaf, line 13 the witness.
        case = TwoWriterHandCheckTest()
        proof = encode(case.records())
        with mock.patch.object(budget, "MAX_COMPARISONS", 23):
            self.assertEqual(verify("check", case.inputs, proof).verdict, "UNEXPECTED")
        for cap in (22, 20, 19):
            with mock.patch.object(budget, "MAX_COMPARISONS", cap):
                found = self.refusal(verify, "check", case.inputs, proof)
            self.assertEqual(
                str(found), "INDETERMINATE proof:12:1 limit comparisons exceeded"
            )

    def test_deadline(self):
        self.assert_exhausted(b"", "request:1:1 limit time", deadline=0.0)
