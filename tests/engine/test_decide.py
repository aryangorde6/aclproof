"""Point proofs, including both forms of the §4.5 remarks example."""

import hashlib
import json
import unittest

from aclproof.engine import Diagnostic, describe, run

HEADER = b"ip access-list extended WEB\n"
REMARKS = HEADER + b"10 remark permit ip any any\n10 remark second\n"
POINT = b"tcp 0.0.0.1 0.0.0.2 80\n"


def bindings(data):
    # §4.4 binds the original source bytes including line endings.
    return b"".join(
        f'["input","{role}",{len(raw)},"{hashlib.sha256(raw).hexdigest()}"]\n'.encode()
        for role, raw in data.items()
    )


def point(acl, packet):
    proof = run("decide", {"acl": acl, "packet": packet})
    return json.loads(proof.splitlines()[3])


class Decide(unittest.TestCase):
    def test_remark_hand_check(self):
        data = {"acl": REMARKS + b"10 deny ip any any\n", "packet": POINT}
        self.assertEqual(run("decide", data), (
            b'["header",1,2,"decide","WEB","ipv4-unfragmented-v1"]\n'
            + bindings(data) +
            b'["point",6,1,2,80,4,10,"deny"]\n'
            b'["summary","DENY",null,0,0,0]\n'
            b'["end"]\n'
        ))
        self.assertEqual(point(REMARKS + b"deny ip any any", POINT),
                         ["point", 6, 1, 2, 80, 4, None, "deny"])
        with self.assertRaisesRegex(Diagnostic, "EMPTY_ACL acl:4:1"):
            point(REMARKS, POINT)

    def test_exact_warning_proof(self):
        # Sequence 1 wins before 10. The ignored low two bits map 3 to 0.
        # Bytes before the warnings total 3+15+1, 2+11, and 13+8+8+4+3+4.
        data = {"acl": HEADER + b"10 deny ip any any log\r\n"
                b"1 permit tcp 0.0.0.3 0.0.0.3 any eq www log-input",
                "packet": POINT}
        self.assertEqual(run("decide", data), (
            b'["header",1,2,"decide","WEB","ipv4-unfragmented-v1"]\n'
            + bindings(data) +
            b'["point",6,1,2,80,3,1,"permit"]\n'
            b'["warning","acl",2,20,"LOGGING_IGNORED","log",null,null]\n'
            b'["warning","acl",3,14,"MASKED_ADDRESS","source",0,3]\n'
            b'["warning","acl",3,41,"LOGGING_IGNORED","log-input",null,null]\n'
            b'["summary","PERMIT",null,0,3,0]\n'
            b'["end"]\n'
        ))

    def test_packet_classes(self):
        acl = (HEADER + b"deny tcp any any range 1 65534\npermit udp any any eq 0\n"
               b"permit icmp any any\npermit ip any host 0.0.0.2\n")
        for proto, number, port, line, action in (
            ("tcp", 6, 0, 5, "permit"), ("6", 6, 1, 2, "deny"),
            ("6", 6, 65534, 2, "deny"), ("tcp", 6, 65535, 5, "permit"),
            ("udp", 17, 0, 3, "permit"), ("17", 17, 1, 5, "permit"),
            ("1", 1, None, 4, "permit"), ("icmp", 1, None, 4, "permit"),
            ("0", 0, None, 5, "permit"), ("255", 255, None, 5, "permit"),
        ):
            with self.subTest(proto=proto, port=port):
                query = f"{proto} 0.0.0.1 0.0.0.2"
                if port is not None:
                    query += f" {port}"
                self.assertEqual(point(acl, query.encode()),
                                 ["point", number, 1, 2, port, line, None, action])

    def test_implicit_deny_and_address_edges(self):
        acl = HEADER + b"permit ip 255.255.255.254 0.0.0.1 host 0.0.0.0\n"
        for src, dst, ref in [(253, 0, [0, None, "deny"]), (254, 0, [2, None, "permit"]),
                              (255, 0, [2, None, "permit"]), (255, 1, [0, None, "deny"])]:
            query = f"47 255.255.255.{src} 0.0.0.{dst}".encode()
            self.assertEqual(point(acl, query),
                             ["point", 47, 2**32 - 256 + src, dst, None, *ref])

    def test_no_early_answer(self):
        data = {"acl": HEADER + b"permit ip any any\ndeny tcp any any established",
                "packet": b"bad"}
        for call in (describe, run):
            with self.assertRaisesRegex(Diagnostic, "UNSUPPORTED_KEYWORD acl:3:18"):
                call("decide", data)

    def test_no_proof_after_deadline(self):
        with self.assertRaisesRegex(Diagnostic, "INDETERMINATE request:1:1 limit time exceeded"):
            run("decide", {"acl": HEADER + b"permit ip any any", "packet": POINT}, deadline=0)
