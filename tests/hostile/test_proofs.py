"""Independent certificates and single-defect variants from SPEC §§4.4–4.5."""

import hashlib
import json

from .cli_helpers import (ALLOW, BLOCK, DENY, PACKET, PERMIT, ROLES, CliCase,
                          acl, witness)


def certificate(op, inputs, records):
    header = ["header", 1, 2, op, "EDGE", "ipv4-unfragmented-v1"]
    bindings = [["input", role, len(text), hashlib.sha256(text.encode("ascii")).hexdigest()]
                for role, text in zip(ROLES[op], inputs, strict=True)]
    return b"".join(json.dumps(record, separators=(",", ":")).encode() + b"\n"
                    for record in [header, *bindings, *records, ["end"]])


POINT_INPUTS = (acl("10 remark alpha", "10 permit tcp any any eq www"), PACKET)
POINT = ["point", 6, 0, 0, 80, 3, 10, "permit"]
POINT_SUMMARY = ["summary", "PERMIT", None, 0, 0, 0]
GOOD_POINT = certificate("decide", POINT_INPUTS, [POINT, POINT_SUMMARY])

DIFF_INPUTS = (BLOCK, ALLOW)
LEAF = ["leaf", *DENY, *PERMIT, None]
OPENED = witness("OPENED", (6, 0, 0, 0), DENY, PERMIT)
ROOTS = ("TCP", "UDP", "ICMP", "OTHER")


def diff_records():
    trees = []
    for root in ROOTS:
        trees.extend([["root", root], LEAF.copy()])
    return [*trees, OPENED.copy(), ["summary", "CHANGED", None, 4, 0, 1]]


# §4.5 worked example. Only TCP is authorized. UDP is the first spill.
CHECK_INPUTS = (BLOCK, ALLOW, "permit tcp any any")
SPILL = witness("UNEXPECTED", (17, 0, 0, 0), DENY, PERMIT)


def check_records():
    trees = []
    for root in ROOTS:
        trees.extend([["root", root], ["leaf", *DENY, *PERMIT, root == "TCP"]])
    return [*trees, SPILL.copy(), ["summary", "UNEXPECTED", False, 4, 0, 1]]


class Proofs(CliCase):
    def reject(self, op, inputs, proof, line, reason):
        self.refuse(op, inputs, f"CHECK_FAILED proof:{line}:1 verification failed {reason}", proof)

    def test_same_length_remark_edit_breaks_binding(self):
        # Original and edited ACLs still pick line 3. Only the raw digest changes.
        self.decide(*POINT_INPUTS, "PERMIT", proof=GOOD_POINT)
        edited = (POINT_INPUTS[0].replace("alpha", "bravo"), PACKET)
        self.reject("decide", edited, GOOD_POINT, 2, "binding")

    def test_point_cannot_name_remark_or_choose_a_different_packet(self):
        # The remark has the right number. The other source would also be permitted.
        for field, value, reason in [(5, 2, "winner"), (2, 1, "binding")]:
            with self.subTest(reason=reason):
                point = POINT.copy()
                point[field] = value
                forged = certificate("decide", POINT_INPUTS, [point, POINT_SUMMARY])
                self.reject("decide", POINT_INPUTS, forged, 4, reason)

    def test_valid_redundant_split_at_last_address(self):
        # Both children have identical winners. The high child is one source wide.
        records = diff_records()
        records[1:2] = [["split", "src", 4294967295], LEAF, LEAF]
        records[-1][3] = 5
        proof = certificate("diff", DIFF_INPUTS, records)
        self.compare(DIFF_INPUTS, "CHANGED", OPENED, proof=proof)

    def test_same_action_far_corner_invalidates_uniform_winner(self):
        # Only the last TCP point hits line 2. A corner replay at zero sees line 3.
        old = acl("permit tcp host 255.255.255.255 host 255.255.255.255 eq 65535",
                  "permit ip any any")
        records = []
        for root in ROOTS:
            records.extend([["root", root], ["leaf", 3, None, "permit", *PERMIT, None]])
        records.append(["summary", "UNCHANGED", None, 4, 0, 0])
        proof = certificate("diff", (old, ALLOW), records)
        self.reject("diff", (old, ALLOW), proof, 5, "winner")

    def test_coverage_needs_all_roots_both_children_and_interior_cuts(self):
        # Diff has three binding records. Missing children are detected at the next record.
        trees = diff_records()
        for defect, records, line in [
            ("no OTHER", trees[:6] + trees[8:], 10),
            ("one child", [trees[0], ["split", "src", 1], LEAF, *trees[2:]], 7),
            ("cut at child boundary", [trees[0], ["split", "dst", 1], ["split", "dst", 1]], 6),
            ("ICMP port", [*trees[:5], ["split", "dport", 1]], 9),
        ]:
            with self.subTest(defect=defect):
                self.reject("diff", DIFF_INPUTS, certificate("diff", DIFF_INPUTS, records),
                            line, "coverage")

    def test_ticket_must_cover_whole_leaf_and_match_bit(self):
        records = check_records()
        proof = certificate("check", CHECK_INPUTS, records)
        self.compare(CHECK_INPUTS, "UNEXPECTED", SPILL, proof=proof)
        # Rebind a narrower ticket. The low corner still belongs but port 65535 does not.
        partial = (BLOCK, ALLOW, "permit tcp any any range 0 65534")
        self.reject("check", partial, certificate("check", partial, records), 6, "membership")
        records[3][-1] = True  # UDP lies entirely outside the original ticket.
        self.reject("check", CHECK_INPUTS, certificate("check", CHECK_INPUTS, records), 8, "membership")

    def test_replayable_nonleast_witness_omissions_and_false_summary(self):
        # UDP port 1 replays the spill, but port 0 comes first.
        later = check_records()
        later[-2][5] = 1
        omitted = check_records()
        del omitted[-2]
        satisfied = check_records()
        satisfied[-1][2] = True  # Old denies the entire requested TCP root.
        for defect, records, line, reason in [
            ("nonleast", later, 13, "witness"),
            ("omitted", omitted, 13, "witness"),
            ("false flag", satisfied, 14, "summary"),
        ]:
            with self.subTest(defect=defect):
                self.reject("check", CHECK_INPUTS, certificate("check", CHECK_INPUTS, records),
                            line, reason)
        # Rebinding the logged source requires a warning before the diff witness.
        logged = (acl("deny ip any any log"), ALLOW)
        self.reject("diff", logged, certificate("diff", logged, diff_records()), 12, "warning")

    def test_strict_wire_types_and_record_boundaries(self):
        # JSON false compares equal to integer zero in Python, but fails the U type.
        point = POINT.copy()
        point[2] = False
        wrong_type = certificate("decide", POINT_INPUTS, [point, POINT_SUMMARY])
        for defect, proof, line, reason in [
            ("boolean source", wrong_type, 4, "format"),
            ("space", b"[ " + GOOD_POINT[1:], 1, "format"),
            ("missing LF", GOOD_POINT[:-1], 6, "format"),
            ("missing end", GOOD_POINT.removesuffix(b'["end"]\n'), 6, "coverage"),
            ("extra end", GOOD_POINT + b'["end"]\n', 7, "coverage"),
        ]:
            with self.subTest(defect=defect):
                self.reject("decide", POINT_INPUTS, proof, line, reason)
