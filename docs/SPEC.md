# The contract: what aclproof accepts, refuses and proves

This is version 1.1 of the contract that both halves of aclproof were written from. The engine and the checker were written separately, each from this document and without reading the other's code. Comments in the code cite its sections, which start at §4 because the document began as part of a longer plan.

It describes a subset of Cisco IOS-style extended IPv4 access lists, as snapshots. It does not predict deployment, routing, what logging does, how fragments are treated, or what a router does when the lines are typed in as commands.

| Section | What it fixes |
|---|---|
| §4.1 | Files, sizes, characters and how positions are counted |
| §4.2 | The complete grammar, and how a list decides a packet |
| §4.3 | Every refusal and warning, and which comes first |
| §4.4 | The proof format |
| §4.5 | What the checker must establish before an answer is printed |
| §4.6 | Rulings on points the sections above leave open |

**Who checks what.** The checker receives the operation, the original bytes of each input and the proof. It returns either the verified answer or one diagnostic. File paths, command spelling and the wording of reports belong to the command line. The checker never follows paths, looks up service names or takes a default from a proof.

## §4.1 Inputs and lexical rules

The caller supplies the requested operation and the following immutable original byte streams in order. The verifier additionally receives the candidate proof as role `proof`. The proof cannot choose the operation or source files.

| Operation | Required roles, in order | Meaning |
|---|---|---|
| decide | acl, packet | First decision for one unfragmented header |
| diff | old, new | Compare decisions everywhere |
| check | old, new, ticket | Compare new against the requested policy everywhere |

- Exactly these roles, no duplicates. Validate each stream in role order, then the proof. Validate the entire policy before evaluating even one packet. One named extended block per ACL. The old and new names must match byte for byte.
- Maximum 1,048,576 bytes per ACL, 4,096 bytes each for ticket and packet, including line endings. Maximum 4,096 content bytes per physical line excluding its ending. Maximum 4,096 physical lines after the ACL header including blanks and remarks. A final newline adds no phantom line.
- Source bytes are printable ASCII 32–126, tab, LF or CRLF. Mixed LF and CRLF accepted. Final newline optional. No BOM, bare CR, NUL or non-ASCII. Ignore blank lines and leading/trailing spaces and tabs. One or more spaces or tabs separate tokens. No quoting, continuation, abbreviation, prompt, separator, inline comment or trailing token. Keywords are exact lowercase. Names and remark bodies retain case.
- Locations are original 1-based physical line and **byte** column. A tab is one byte. Point at the first byte of a bad token, the bad byte itself for encoding, and one past the raw content for a missing operand. EOF after a newline is column 1 of the next line. Empty input is 1:1. Preserve locations through sorting.
- Decimal tokens are ASCII digits only, no sign or leading zero except the single digit 0. A dotted IPv4 value is exactly four such octets in 0–255. Apply the same rules to masks. No hostnames, shorthand, CIDR text, hexadecimal or octal. A name has 1–30 ASCII letters or digits and starts with a letter.

## §4.2 Complete line grammar

Each row lists tokens from left to right. “Optional” means zero or one occurrence. No other forms are accepted.

| Line or component | Tokens in order |
|---|---|
| ACL header | `ip` then `access-list` then `extended` then name. First nonblank line only |
| Comment | Optional sequence, then `remark`, then 1–100 bytes of text after trimming surrounding spaces and tabs. Internal spaces and tabs count. Remaining text is opaque. No comments in tickets |
| Decision | Optional sequence, action, protocol, source, destination, optional destination-port clause, optional logging token |
| Sequence | Decimal 1–2,147,483,647 on decisions and remarks. Every decision numbered or every decision unnumbered within each block. Remarks may freely use either form |
| Action | `permit` or `deny` |
| Protocol | Exactly `ip`, `tcp`, `udp` or `icmp`. No protocol numbers in rules |
| Each address | `any` alone, `host` followed by one IPv4 value, or one IPv4 value followed by one dotted wildcard. A bare address is incomplete |
| ip and icmp | No port or match qualifier. Both addresses mandatory. ACL logging remains optional |
| tcp and udp | After the **destination** only, either `eq` then one decimal port, or `range` then low then high. Ports 0–65535. Low strictly below high. Both included |
| TCP alias | Only `eq www` after a TCP destination, meaning 80. No aliases in ranges, UDP or packet input |
| Logging | One final bare `log` or `log-input` on an ACL decision only |
| Ticket | Exactly one nonblank line. Action, protocol, source, destination, optional destination-port clause under the same rules. No sequence, header, remark, logging or structural operation |
| Packet | Exactly one nonblank line. Protocol, source IPv4, destination IPv4, then exactly one decimal destination port for TCP/UDP and none otherwise. Protocol is `tcp`, `udp`, `icmp` or decimal 0–255. No `ip`, `OTHER`, `gre`, source port, flags or fragment fields |

**Normalization and evaluation**

1. Convert IPv4 to unsigned network-order integers. A wildcard is zero or a suffix of one bits preceded only by zeros, including 32 ones. A one ignores that address bit. Clear ignored bits for the inclusive low address, then add the wildcard for the inclusive high address. A host is a zero mask, any covers 0 through 4,294,967,295. Keep network and broadcast values. Warn for each address where clearing bits changes the base, even on tickets.
2. For TCP/UDP, omitted port means 0–65535, equality means equal low and high. No ports exist on other rule types. Protocol numbers 6, 17, 1 denote TCP, UDP, ICMP respectively. OTHER represents the other 253 values. The ip selector covers every class. Only TCP and UDP inspect destination port.
3. Validate each remark's optional number and text, then discard the remark before determining numbering mode, sorting, matching, duplicate checks, decision counts or warnings. Its number may repeat another remark or a decision. It still consumes a physical line and bytes and affects the input digest. Never renumber subsequent source locations. A file of remarks alone after its header is EMPTY_ACL.
4. Within one ACL reject repeated decision sequences and repeated normalized decisions. A decision key is **action, selector, source low/high, destination low/high, port low/high** in this order. Endpoints here are inclusive. Use absent ports for ip and icmp. Ignore sequence, spelling, locations and logging in this key. A duplicate after normalization is refused even if a device might distinguish the logging. Never compare ticket identity against ACL keys.
5. Sort numbered decisions numerically. Unnumbered decisions stay in file order without invented sequences. Each ACL must contain a decision. First matching action wins. Otherwise use implicit deny. An explicit deny and implicit deny have the same decision but different references.
6. Independently expose the ordered decision keys, ACL name, sequence or absence, physical line and action column, and warnings for comparison in the integration tests. For a ticket expose its key and location. For a packet expose its numeric protocol, addresses and applicable port. Compare values only, never share parsing logic.

## §4.3 Diagnostics and exits

Print one failure on standard error and no verdict on failure. Diagnostic shape in field order is **CODE role:line:byte_column detail** with one space between fields and one terminating LF. Decimal locations have no padding. A warning has the same shape on standard error after verification. Use role `request` for invocation failures, unexpected program faults and whole-run limits, `proof` for proof failures, otherwise the source role. Use 1:1 for a failure without a source location. No stack traces or whole input lines. Fixed details below are lowercase unless a literal is shown. Replace angle-bracket fields with their values.

**Priority.** Check invocation first. For each input check read and byte limit, then scan lines in physical order. On each line check line count, length, encoding, then syntax left to right, then duplicates. Validate the complete new header before checking its name against old. Check empty input at EOF. An invalid first line cannot be rescued by a later line. A valid remark body bypasses token classification. Duplicates point to the later physical occurrence and cite the first decision. An unsupported or malformed first token after an otherwise complete decision still invalidates the entire request.

| Exit | Code | Trigger and detail |
|---|---|---|
| 2 | USAGE | Wrong operation or roles — `invalid operation or input roles` |
| 2 | IO_ERROR | Read or write failure — `cannot read input`, `cannot write proof` or `cannot write answer` |
| 2 | INPUT_TOO_LARGE | First byte over the source limit — `input byte limit exceeded` |
| 2 | TOO_MANY_LINES | Excess body line, column 1 — `body line limit exceeded` |
| 2 | LINE_TOO_LONG | Byte 4,097 — `line byte limit exceeded` |
| 2 | BAD_BYTE | First forbidden byte — `invalid byte 0x<HH>` with uppercase hex |
| 2 | SHOW_OUTPUT | Display heading, prompt, status or counter — `expected a configuration block, found display output` |
| 2 | UNSUPPORTED_ACL | Standard, numbered or IPv6 form — `unsupported ACL <form>` with standard, numbered or ipv6 |
| 2 | BAD_HEADER | Missing header token, invalid name or surplus header token — `expected ip access-list extended NAME` |
| 2 | MULTIPLE_ACLS | Another block header — `one ACL per file` |
| 2 | NAME_MISMATCH | New name token — `ACL names differ` |
| 2 | EMPTY_ACL | Empty, blank, header-only or remarks only — `expected at least one decision` |
| 2 | BAD_REMARK | Missing text or byte 101 of trimmed text — `remark requires 1 to 100 bytes` |
| 2 | BAD_SEQUENCE | Invalid decision or remark number — `expected sequence 1 to 2147483647` |
| 2 | MIXED_SEQUENCE | First decision of the other form, at its first token — `mixed sequence numbering` |
| 2 | DUPLICATE_SEQUENCE | Later decision number, cite the first decision with this number — `sequence first used at <line>:<column>` |
| 2 | DUPLICATE_ACE | Later action — `decision first used at <line>:<column>` |
| 2 | BAD_ACTION | Invalid or missing ACL action — `expected permit or deny` |
| 2 | MISSING_PROTOCOL | End of line or address in selector position — `expected protocol before source` |
| 2 | UNSUPPORTED_PROTOCOL | Any other selector, including numeric — `unsupported protocol <token>` |
| 2 | BAD_ADDRESS | Missing or malformed address — `invalid <side> address` |
| 2 | BAD_WILDCARD | Missing or malformed dotted mask — `invalid <side> wildcard` |
| 2 | UNSUPPORTED_WILDCARD | Non-suffix mask, at mask — `non-contiguous <side> wildcard` |
| 2 | SOURCE_PORT | Operator between addresses — `source port operator <token> unsupported` |
| 2 | UNSUPPORTED_PORT | Unsupported destination operator, nontransport port or alias — `unsupported port token <token>` |
| 2 | BAD_PORT | Missing, malformed or out-of-range number — `expected port 0 to 65535` |
| 2 | BAD_RANGE | Equal or descending bounds, at upper operand — `expected increasing port bounds` |
| 2 | UNSUPPORTED_KEYWORD | Recognized unsupported selector — `unsupported keyword <token>` |
| 2 | ICMP_QUALIFIER | ICMP type, code or message — `unsupported ICMP qualifier <token>` |
| 2 | EXTRA_TOKEN | Unconsumed suffix including a second port, logging argument or repeated log — `unexpected token <token>` |
| 2 | INVALID_TICKET | Empty, second line, non-action start or logging — `expected one unnumbered decision without logging` |
| 2 | INVALID_PACKET | Bad packet field, missing field, extra field or second line — `expected unfragmented protocol source destination and applicable port` |
| 3 | INDETERMINATE | Budget exhausted — `limit <reason> exceeded`, reason is leaves, comparisons, proof_bytes or time |
| 3 | CHECK_FAILED | Malformed, incomplete, mismatched or unsound proof or parser disagreement — `verification failed <reason>` |
| 3 | INTERNAL_ERROR | Unexpected program fault only — `internal error, no answer` |

**Diagnostic dispatch.** These rules fix overlaps in the table.

- For source limits locate the first excess byte as if reading raw bytes split on LF. For token details print at most the first 32 printable ASCII bytes of that token, with no added punctuation. Side is `source` or `destination`. Use the first missing token's end-of-line location. A second nonblank ticket or packet line fails at its first token. A bad packet always uses INVALID_PACKET after lexical checks.
- In ACL input recognize a first token `show`, a first token ending in # or >, or the token prefixes `Extended IP access list` and `Standard IP access list` before header/action checks. At an unconsumed suffix beginning with a left parenthesis, including counters and inactive tags, use SHOW_OUTPUT. Never strip. In header position, `access-list` or an all-digit extended name means numbered, initial `ipv6` means ipv6, and `ip access-list standard` means standard. Point to the discriminating token. Other malformed first lines are BAD_HEADER at the first mismatch. A later `ip access-list` prefix takes MULTIPLE_ACLS at ip. A missing header on an entirely blank stream is EMPTY_ACL.
- In an ACL body treat a first token starting with a digit, plus or minus as a sequence candidate. Validate it before examining the next token. If the next token (or first token without a sequence) is remark, validate only the trimmed text and finish that line. Missing text points to end of line. Otherwise check action, mixed numbering, remainder of the decision, duplicate decision number, duplicate decision key in that order. Ticket structure errors use INVALID_TICKET even for a numbered remark or invalid leading sequence. Ordinary errors inside its decision use the ACL field errors. Reject logging on a ticket at the log token.
- At each selector, address, wildcard, port or suffix position first recognize `established`, `fragments`, `time-range`, `object-group`, `dscp`, `precedence`, `tos`, `option`, `ttl`, `match-all`, `match-any`, `syn`, `ack`, `fin`, `psh`, `rst`, `urg` as UNSUPPORTED_KEYWORD. Recognize signed forms of those six flags too. Use the token as written. A separated sign followed by a flag is located at the sign and reported as the combined signed flag. Do not search ahead past a prior error.
- `host`, `any` or a dotted token in protocol position indicates MISSING_PROTOCOL. The operators are eq, range, lt, gt and neq. An operator between complete source and destination gives SOURCE_PORT. At a complete destination reject any operator for ip or icmp and lt, gt or neq for TCP/UDP as UNSUPPORTED_PORT. In a port operand slot a token starting with a letter other than the allowed alias token gives UNSUPPORTED_PORT, including ftp-data. Other bad operands are BAD_PORT. An unrecognized nonlogging token immediately after an ICMP destination is ICMP_QUALIFIER. Otherwise leftover tokens use EXTRA_TOKEN.
- Warnings are nonfatal and sorted by role order, line and column. MASKED_ADDRESS at the address token has detail `<side> matches <low> through <high>` in dotted decimal. LOGGING_IGNORED at each log token has detail `<token> excluded from decision`. Print verified warnings even on a clean decision. ALREADY_SATISFIED is a summary flag on check, never a warning record.

**Parser agreement.** In the integrated run, compare both parses even on rejection. Agreement on the first source error returns that error. If one accepts and the other refuses, or their errors differ, return CHECK_FAILED parser at the earliest disputed location in input order. Two successful parses must agree on §4.2 item 6, including warnings. Use the first disputed physical line and token, or 1:1 of that role if unavailable. If only the ordering of two entries differs, use the earlier physical action. Do not compare internal storage or generated tree shapes. Budget and I/O failures retain their own status.

## §4.4 Certificate wire format

One flat JSON array per physical line, ASCII, terminated by LF including the last line. No whitespace outside strings, BOM, CR, blank lines, nested structures, escapes, duplicate records outside the allowed repetitions or trailing bytes. String values are the exact literals or restricted values defined here. No free text. Maximum 512 content bytes per record. Reject invalid types before comparison, especially booleans masquerading as integers. Reject nesting and excessively long numbers before decoding.

**Notation in this table is descriptive.** The record label is the literal string value of field 1, `kind`. The other fields follow in the exact order shown. Names identify positions and do not appear on the wire. S is a string, U is an unsigned decimal JSON integer (at most 10 digits, no padding, sign, fraction or exponent), B is a JSON boolean, and ? also allows JSON null. No missing or additional fields.

| kind (S) | Remaining fields in order | Repetition and constraints |
|---|---|---|
| header | format_version U, semantics_version U, operation S, acl_name S, domain S | Once, first. v1.1 uses integer format_version 1 and semantics_version 2. Reject any other combination as CHECK_FAILED binding. Operation from request. Exact source name. Domain `ipv4-unfragmented-v1` |
| input | role S, byte_length U, sha256 S | Once per source role in §4.1 order. Exact original length and 64 lowercase hexadecimal digits for SHA-256 over raw bytes, including line endings. No proof self-digest |
| point | protocol U, src U, dst U, dport U?, line U, seq U?, action S | Exactly one for decide only. Match caller's independently parsed packet and first decision |
| root | protocol_class S | diff and check only. Exactly TCP, UDP, ICMP, OTHER in this order. Each immediately followed by its own complete tree |
| split | axis S, cut U | Internal node. Axis `src`, `dst` or `dport`. Followed by low subtree then high subtree |
| leaf | old_line U, old_seq U?, old_action S, new_line U, new_seq U?, new_action S, in_ticket B? | Terminal node. Membership is null on diff and boolean on check |
| warning | role S, line U, column U, code S, field S, low U?, high U? | Exactly one per derived warning, in §4.3 order. For MASKED_ADDRESS use source or destination and inclusive integer bounds. For LOGGING_IGNORED use log or log-input and two nulls |
| witness | category S, protocol U, src U, dst U, dport U?, old_line U, old_seq U?, old_action S, expected_action S, new_line U, new_seq U?, new_action S | One per present category in §4.5 order, none for decide. On diff expected_action equals old_action |
| summary | verdict S, already_satisfied B?, leaf_count U, warning_count U, witness_count U | Once. Counts cover exactly the corresponding records. Zero leaves for decide. Already-satisfied is null except for check |
| end | No further fields | Once immediately after summary, then EOF |

**Stream order.** Header, inputs, either point or four root/tree pairs, warnings, witnesses, summary, end. A full tree is either one leaf or a split with exactly two full children. No node IDs, backreferences, optional metadata, padding, checksums of normalized inputs or out-of-band defaults.

**Field meaning.** Source and destination are 0–4,294,967,295. Protocol is a number 0–255, including OTHER's concrete representative. Port is 0–65,535 for TCP and UDP and null otherwise. Actions are lowercase permit or deny. A winner reference carries the original positive physical line, the original explicit sequence or null, and the action on that line. Only implicit deny uses line 0, null sequence and deny. Warnings never use line 0. Refer to each input's own lines.

## §4.5 What the verifier must establish

1. **Bind inputs.** Independently parse the supplied byte streams. Require their role order, lengths, digests, ACL name, domain, versions, operation and packet to agree. In integrated runs a normalized parser disagreement blocks release even if the final decisions happen to agree. An external verification needs only the invocation, sources and proof.
2. **Reconstruct coverage.** The four roots are disjoint. Each starts with source and destination half-open intervals from 0 to 2³². TCP and UDP also have destination port from 0 to 65,536 exclusive. For a split the axis must exist, and its integer cut must be strictly between the current endpoints. Low excludes the cut and high includes it. Other axes are unchanged. Consume the whole tree using bounded pending regions, then the next root. Missing or extra children fail. The four trees together have twice the leaf count minus four nodes, excluding root markers.
3. **Check uniform winners.** In each list, a rule intersects a region only when its selector includes the root and its interval overlaps on every applicable axis. A matching ip rule has no port restriction. Convert inclusive rule bounds to half-open by adding one to the high endpoint using wide arithmetic. Intervals touching only at an excluded endpoint are disjoint. A winning entry must contain the entire region and every earlier entry must be disjoint. If the first intersection is partial, reject the leaf even when later actions agree. Implicit deny requires every rule to miss. Verify both references and actions. For decide just replay the full ordered list on the caller's point.
4. **Derive findings.** On diff compare decisions, ignoring winner identity and logging. Deny becoming permit is OPENED, permit becoming deny is CLOSED. On check, independently prove that every leaf is wholly inside or wholly outside the one ticket. Reject partial coverage or a false membership bit. Inside, expected is the ticket action and disagreement is MISSING. Outside, expected is old and disagreement is UNEXPECTED. Preserve the old winner inside. ALREADY_SATISFIED is true exactly when old has the requested action everywhere inside. It can coexist with any check verdict. The ticket has priority regardless of list numbering. A deny ticket removes access. There is no structural deletion ticket.
5. **Recompute witnesses.** Each category present must have exactly one witness. Order OPENED then CLOSED for diff, MISSING then UNEXPECTED for check, omitting absent categories. Pick the least offending header by root order, then numeric source, destination, port. Use lower corners of failing leaves and protocol 47 for OTHER. Replay the chosen header directly against both policies and, for check, the ticket. Require exact category, references and actions. A replay alone cannot prove an absent category.
6. **Rebuild the report.** Check every warning, count, flag and end marker. Reject a mismatch, including a missing required witness or a one-sided verdict hiding a second finding. A different sound partition is valid. Input digests bind bytes to roles, they do not prove the supplied snapshot is complete or authentic.

| Operation | Verified summary.verdict | Exit |
|---|---|---|
| decide | PERMIT or DENY matching the point action | 0 for either |
| diff | UNCHANGED if no category, otherwise CHANGED | 0 or 1 respectively |
| check | EXACT when both categories absent | 0 |
| check | MISSING, UNEXPECTED or MISSING+UNEXPECTED, exactly as written without spaces | 1 |

**Bounds and failure handling.** Use the same verdict exits for independent verification. Withhold success output and any final proof file until completion. No partial verdicts. A malformed caller input gets exit 2. A correctly rejected supplied proof always gets exit 3.

- At most 4,194,304 proof bytes including LF. At most 20,000 total leaves including unfinished boxes. Start with four for a comparison and add one per split. At most 8,000,000 rule/region tests **per component**. Count a rule tested against a region or point once per examination, including selector misses, candidate filtering and replay. An exact index may exclude rules without examining them individually. Count each indexed region lookup and each resulting rule examined. Never infer coverage from an index supplied by the producer. The verifier must establish the first intersection or its absence independently. No quadratic leaf-pair comparisons.
- A five-second monotonic deadline starts before input processing and spans analysis and verification in the integrated run. A standalone verifier gets five seconds from its own start. Check during scans and record consumption and before release. A proposed operation exceeding a cap stops before growth. On simultaneous limits prefer time, proof_bytes, leaves, comparisons. Report INDETERMINATE with the relevant role and location if known.
- For CHECK_FAILED the finite reasons are `format` (invalid record syntax, arity, type or length), `binding` (header, source or query mismatch), `coverage` (order, roots, cuts, truncation or trailing content), `winner`, `membership`, `warning`, `witness`, `summary`, `parser` (integrated disagreement). Use the first bad record in stream order, column 1, or the next record's line at premature EOF. First validate syntax and field types, then structural position, then values in table order. An absent required warning or witness is detected at the next record. For parser disagreement use the role and first differing location. Defects in the verifier itself use INTERNAL_ERROR. Never retry by dropping rules or switching to sampling.
- A missing final LF on an otherwise complete last record is format. An absent end record at a record boundary is coverage. An unexpected extra record after end is coverage. A bad point header is binding, a false point result is winner. A remark reference can never win. A false leaf ticket bit is membership. Wrong or surplus warning, witness or summary content uses its corresponding reason. No optional JSON fields. An independent check of a single proof does not require producer access.

**Independence check.** The checker may cheaply narrow candidates using its own ordered intervals or bit sets. Independently scan the original ordered rules for concrete points and witnesses. For every optimized lookup test against an exhaustive scan in the checker's own small-domain tests, including a rule that covers only the far edge of a leaf. Never accept a leaf after checking only its lower corner.

**Worked example, checked by hand.** Both files name WEB on line 1 and have one unnumbered decision on line 2. Old denies every IPv4 header. New permits every IPv4 header. The ticket permits any TCP header. Four unsplit roots suffice. Only TCP is inside. Expect UNEXPECTED, already_satisfied false, four leaves, zero warnings, one witness and exit 1. The first outside root is UDP, so the witness is protocol 17 with both addresses 0.0.0.0 and destination port 0. Old and expected deny, new permits. Both references use line 2 and null sequence. Dropping OTHER fails coverage even though the UDP witness remains valid.

**Worked example with remarks, checked by hand.** In WEB, line 2 has sequence 10 and the remark text “permit ip any any”. Line 3 is another remark with number 10. Line 4 has sequence 10 and denies IP from any source to any destination. Every packet must reference line 4, sequence 10. Removing the decision's number leaves an accepted unnumbered list, still line 4. Removing line 4 entirely gives EMPTY_ACL. A proof for the original bytes cannot certify the edited file.

**Documentary basis for this section.** Cisco describes [named lists, address forms, logging and defaults](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-create-ip-apply-0.html), [first match, remark text and port ranges](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-acl-seq-num.html), [sequence handling](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-acl-seq-num.html), [numbered remarks](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/xe-16-12/sec-data-acl-xe-16-12-book/sec-acl-seq-num.html), [wildcards](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-access-list-ov-0.html), [IP protocols](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/security/m1/sec-m1-cr-book/sec-cr-p1.html) and [TCP www](https://www.cisco.com/c/en/us/support/docs/ip/access-lists/26448-ACLsamples.html). [IANA protocol numbers](https://www.iana.org/assignments/protocol-numbers/protocol-numbers.xhtml) identify the packet classes. The refusal set, remark collision policy, ticket meaning, limits and proof format are product decisions. No external lookup is needed at runtime.

## §4.6 Rulings

Both halves must give the same first diagnostic, so these points are settled here.

1. `DUPLICATE_SEQUENCE` is located at the later sequence token and cites the first decision's **sequence token**. `DUPLICATE_ACE` is located at the later action and cites the first decision's action token.
2. A token starting with `(` after a complete header, a complete ACL decision or a complete ticket decision is `SHOW_OUTPUT`. After an ICMP destination too: `permit icmp any any (3 matches)` is `SHOW_OUTPUT`, not `ICMP_QUALIFIER`.
3. "A first token ending in # or >" is literal. `R1#show run` has the first token `R1#show`, so it is `BAD_HEADER`.
4. Inside an ACL body only the prefix `ip access-list` is `MULTIPLE_ACLS`. `access-list 101 ...` and `ipv6 ...` there are `BAD_ACTION`.
5. In protocol position, a "dotted token" is any token that contains a dot: `permit x.y any any` is `MISSING_PROTOCOL`.
6. `SOURCE_PORT` needs a complete source. `permit tcp 10.0.0.1 eq 80 any` is `BAD_WILDCARD` at `eq`.
7. After the destination of an ip, tcp or udp rule, a bare port or `www` is `EXTRA_TOKEN`. After an ICMP destination it is `ICMP_QUALIFIER`, because a bare number there is an ICMP type. An operator after `log` is `EXTRA_TOKEN`.
8. An unsupported keyword in a port operand slot is `UNSUPPORTED_KEYWORD`, ahead of `UNSUPPORTED_PORT`.
9. A missing operand points one past the raw line content, so trailing spaces and tabs count.
10. Blank lines before the header do not count toward the 4,096 body lines. Every line after the header does.
11. The time limit is always `INDETERMINATE request:1:1 limit time exceeded`.
12. A first line such as `Current configuration : 75 bytes` is `BAD_HEADER`. The §4.3 dispatch list of what counts as display output is complete, and this line is not in it.

Two more points are about the command line alone:

13. It reads every file, each up to one byte past its limit, before it looks inside any of them. So a file that cannot be read is reported first, even if an earlier file is malformed.
14. After a `USAGE` failure, or an `UNSUPPORTED_PORT` failure for a port name, it may add one line that starts with `hint: `. The hint is advice and not part of the diagnostic.
