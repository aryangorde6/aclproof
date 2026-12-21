# aclproof

**Does this firewall change do only what the ticket says?**

**[Watch the demo video (2 min 23 s)](https://youtu.be/wtYC_G9p0B4)**

Discipline: **Precision** (Code Olympics Winter Championship 2026). Python 3.10 or newer, standard library only, nothing to install, no network.

aclproof compares the old and new firewall rules with a one-line request (the ticket). If the change is wrong, it shows an example packet and the rules responsible.

Every answer comes with a proof, and a second, separately written program checks that proof before aclproof prints anything. Add `--proof FILE` to save it.

In the example below, the right number of addresses can reach the web server, yet the firewall blocks one address that was asked for and lets in one that nobody asked for. [Run it yourself](#run-it).

[![Line 10 blocks a packet from 192.0.2.117, which the ticket allows. Line 30 lets in a packet from 198.51.100.117, which the ticket never requested.](docs/demo.gif)](https://youtu.be/wtYC_G9p0B4)

## Would you approve this change?

An access list puts firewall rules in order. The first rule that matches a packet lets it through (`permit`) or blocks it (`deny`). If no rule matches, the firewall blocks it. Numbered lines run in number order, wherever they sit in the file.

The old list denies everything. The ticket asks for 256 addresses, 192.0.2.0 to 192.0.2.255, to reach one web server:

```
permit tcp 192.0.2.0 0.0.0.255 host 10.0.1.9 eq 443
```

This is the new list:

```
ip access-list extended WEB
20 permit tcp 192.0.2.0 0.0.0.255 host 10.0.1.9 eq 443
90 deny ip any any
10 deny tcp host 192.0.2.117 host 10.0.1.9 eq 443
30 permit tcp host 198.51.100.117 host 10.0.1.9 eq 443
```

The ticket's line is there, and the list lets in exactly 256 addresses. It is still wrong:

```console
$ python3 -m aclproof check examples/old.acl examples/new.acl examples/ticket.txt
MISSING+UNEXPECTED: part of the ticket was not done, and traffic outside it changed
MISSING: tcp 192.0.2.117 -> 10.0.1.9 port 443
  the ticket says permit, but it is denied by new line 4 (sequence 10)
UNEXPECTED: tcp 198.51.100.117 -> 10.0.1.9 port 443
  not in the ticket: was denied by old line 2 (sequence 90), now permitted by new line 5 (sequence 30)
checked independently: 14 regions
$ echo $?
1
```

One address that was asked for is blocked, and one that nobody asked for gets in. Exit status 1 means "the change is wrong", not a crash. Without the lines numbered 10 and 30 the change is right:

```console
$ python3 -m aclproof check examples/old.acl examples/fixed.acl examples/ticket.txt
EXACT: the change does what the ticket says and nothing else
checked independently: 10 regions
```

## Run it

On Windows, use `python` wherever this page says `python3`. Expect `MISSING+UNEXPECTED` and exit status 1 for this example.

```
git clone https://github.com/aryangorde6/aclproof.git
cd aclproof
python3 -m aclproof check examples/old.acl examples/new.acl examples/ticket.txt
```

| Command | Question it answers |
|---|---|
| `check OLD NEW TICKET` | Does the change do what the ticket says, and nothing else? |
| `diff OLD NEW` | Do the two lists decide any packet differently? It names the first one opened and the first one closed |
| `decide ACL PACKET` | Which line decides this packet? |
| `verify OPERATION FILES... PROOF` | Does a saved proof hold? This runs the checker alone |

| Exit status | Meaning |
|---|---|
| 0 | `EXACT`, `UNCHANGED`, or the decision for one packet |
| 1 | `MISSING`, `UNEXPECTED`, `MISSING+UNEXPECTED` or `CHANGED` |
| 2 | An input was refused, or something could not be read or written. The message says which one (such as `new`), the line and the byte column |
| 3 | No verified answer: the proof failed, or a size or time limit was reached |

## Run the tests

One command runs all of them, from the repository root:

```
python3 -m unittest
```

There are 349 tests, and they take under a minute.
The suite passed on Ubuntu with Python 3.10, 3.14 and 3.15, and on Windows and macOS with Python 3.14.

## Try to break it

Each of these files except `/dev/zero` is in the repository. Run one with `python3 -m aclproof decide FILE examples/packet.txt`, or write your own.

| File | What is wrong with it | Answer |
|---|---|---|
| `examples/broken/empty.acl` | Empty | `EMPTY_ACL acl:1:1 expected at least one decision` |
| `examples/broken/only-a-comment.acl` | Empty, apart from a comment | `EMPTY_ACL acl:3:1 expected at least one decision` |
| `examples/broken/pasted-show-output.acl` | Malformed: a status report, not a configuration | `SHOW_OUTPUT acl:1:1 expected a configuration block, found display output` |
| `examples/broken/not-ascii.acl` | Malformed: a letter outside ASCII | `BAD_BYTE acl:2:17 invalid byte 0xC3` |
| `examples/broken/port-name.acl` | A port name it does not know | `UNSUPPORTED_PORT acl:2:33 unsupported port token https` |
| `examples/broken/unsupported-keyword.acl` | A rule about connections, not single packets | `UNSUPPORTED_KEYWORD acl:2:30 unsupported keyword established` |
| `/dev/zero` | Huge: a file that never ends | `INPUT_TOO_LARGE acl:1:1048577 input byte limit exceeded` |
| `examples/broken/half-numbered.acl` | Ambiguous: only some lines are numbered, so there is no single order | `MIXED_SEQUENCE acl:3:1 mixed sequence numbering` |
| `examples/broken/repeated-line.acl` | Ambiguous: a router may ignore the repeated line | `DUPLICATE_ACE acl:4:4 decision first used at 2:4` |

The port name also gets a second line, `hint: write the port number instead`.

One odd input is answered, with a warning, because Cisco documents what it means. `192.0.2.5 0.0.0.255` covers the whole network and not just address 5:

```console
$ python3 -m aclproof decide examples/broken/host-bits.acl examples/packet.txt
MASKED_ADDRESS acl:2:12 source matches 192.0.2.0 through 192.0.2.255
PERMIT: tcp 192.0.2.117 -> 10.0.1.9 port 443
decided by line 2
```

You can also attack the proof. `examples/forged.proof` is a real proof of the wrong change above, edited to say `EXACT`:

```console
$ python3 -m aclproof verify check examples/old.acl examples/new.acl examples/ticket.txt examples/forged.proof
CHECK_FAILED proof:33:1 verification failed witness
```

To try your own forgery, save an honest proof with `--proof my.proof`, change it in a text editor and run `verify` on it. A few edits still leave a valid proof of the same answer, such as making the same two cuts in the other order.

## How it works

```
 old list ──┐
 new list ──┼──► engine ──► answer and proof ──┐
 ticket ────┤                                  ├──► checker ──► proof holds: print the answer
            └──────────────────────────────────┘           └──► proof fails: no answer, exit 3
```

1. **The engine** cuts the space of packets into regions by source address, destination address, protocol and port. It keeps cutting until each region is decided by one line of the old list and one line of the new list. Comparing those two lines then settles the question for every packet in the region.
2. **The proof** is that list of cuts and regions, one small JSON record per line.
3. **The checker** reads the original files again with its own parser. It confirms that the regions cover every packet, that the named line really is the first match for its whole region, and that the verdict follows.
4. **The command line** also compares how the two programs read the files. If they disagree, it prints no answer.

The full rules are in [docs/SPEC.md](docs/SPEC.md), and comments in the code cite its sections.

| Path | What it holds |
|---|---|
| `aclproof/engine/` | Finds the answer and writes the proof |
| `aclproof/checker/` | Checks the proof. Imports nothing from the engine |
| `aclproof/cli.py` | Reads the files, runs both and prints the result |
| `tests/` | One folder for each half, plus tests of the whole program. `tests/hostile/` was written from the spec alone, without seeing the code |
| `tools/benchmark.py` | Times it on large lists |

## Claims and their tests

A test fails if a name in this table stops existing, or if a command on this page prints something else.

| Claim | Tests |
|---|---|
| The wrong list above permits 256 addresses, and both mistakes are found | `tests.test_review_cases.SameCountWrongPackets` |
| Numbered lines run in number order, and unnumbered ones in file order | `tests.test_review_cases.OrderOfTheLines`, `tests.checker.test_describe.DescribeTest` |
| Answers match a brute-force check of small random lists | `tests.engine.test_referee.Referee`, `tests.checker.test_end_to_end.HonestProofTest`, `tests.hostile.test_changes.Changes.test_seeded_check_against_first_match` |
| A valid proof of each of the three operations, altered in each field, record and length in turn, is refused | `tests.checker.test_end_to_end.AlteredProofTest`, `tests.checker.test_end_to_end.AlteredDiffProofTest`, `tests.checker.test_end_to_end.AlteredDecideProofTest` |
| A proof altered at random never gives a different answer | `tests.test_agreement.AlteredProofs` |
| The two parsers give the same answer on 4,000 inputs with one damaged line each | `tests.test_agreement.SameReading` |
| The engine and the checker do not import each other | `tests.test_boundary.Independence` |
| If the two read a file differently, there is no answer | `tests.test_cli.Disagreement` |
| With any of 12 bugs planted in the engine, the program gives no answer instead of a wrong one. A bug planted in the checker is caught by a forged proof | `tests.test_planted_bugs.PlantedBugs` |
| `verify` works on a copy with the engine deleted | `tests.test_cli.SavedProof` |
| Lists with a different port on each of 100 lines, or 50 ports shared by 100 servers, get an answer | `tests.test_agreement.LongServiceLists`, `tests.engine.test_services` |
| Two 70-line lists that are built differently get an answer, whichever of them is the old one | `tests.engine.test_services.ServiceCuts.test_sources_against_servers_in_both_directions` |
| Protocols other than TCP, UDP and ICMP are covered | `tests.engine.test_compare.Comparisons.test_only_other`, `tests.test_cli.SavedProof.test_leaving_out_the_other_protocols_is_rejected` |
| The first and last address and port of a range are handled | `tests.checker.test_verify.FarEdgeTest`, `tests.engine.test_decide.Decide.test_packet_classes`, `tests.engine.test_decide.Decide.test_implicit_deny_and_address_edges` |
| Empty, malformed, huge and ambiguous files are refused at the exact byte | `tests.test_review_cases.FourKindsOfJudgeInput`, `tests.hostile.test_inputs.Inputs` |
| False proofs written by hand from the spec are refused, and true ones accepted | `tests.hostile.test_proofs.Proofs` |
| An unexpected fault gives exit 3, with no answer and no traceback | `tests.test_cli.Faults`, `tests.engine.test_boundary.Boundary` |
| If the answer cannot be written, the exit status is 2 and not a verdict | `tests.test_cli.BrokenOutput` |
| Running out of time, regions, comparisons or proof size gives exit 3 and no answer | `tests.engine.test_limits.Limits`, `tests.checker.test_verify.LimitTest`, `tests.test_cli_edges.OneRun` |
| A 61-line blocklist of scattered values needs too many regions, and the program says so | `tests.test_review_cases.Blocklist` |
| `--proof` does not overwrite an input file, under its own name or through a link | `tests.test_cli.VerifiedAnswers.test_the_proof_never_replaces_an_input_file` |
| Python 3.9 gets one clear line and not a syntax error | `tests.test_cli.OldPython` |
| One command finds every test file | `tests.test_boundary.OneCommandRunsEverything` |
| The commands and answers on this page are real | `tests.test_readme.Readme` |

## Decisions

- **Refuse, don't guess.** A wrong "looks fine" is the worst thing this tool could say, so it refuses whatever it does not model and says where.
- **Compare whole lists, not typed commands.** If you type a line that repeats an existing one under a new number, the router makes no change ([Cisco's description](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-acl-seq-num.html)). So aclproof compares the lists as saved, and refuses repeated lines.
- **Two programs, on purpose.** There are two parsers and two ways of finding the first match. That is duplicated work, but it means that a mistake in one half should be caught by the other. The tests plant 12 bugs in the engine, one at a time, and each time the program refuses to answer. In one of them the engine changes its own input, so each half gets its own copy.
- **Read the ticket as a rule.** Inside the ticket, the new list must do what the ticket says. Everywhere else it must do what the old list did. A ticket is one line, written like a line of an access list.
- **Count every protocol.** `permit ip` covers 256 protocols, not just TCP and UDP. The 253 besides TCP, UDP and ICMP are tracked as one group, and protocol 47 stands for them in the output.

## How I used AI tools

I ran this project alone, and AI tools wrote the code under my direction. I ran the build the way aclproof itself works: nothing counts until something independent has checked it.

**What I decided**

- **The idea.** I picked it from three that AI tools suggested, and kept it to one question: does this change do only what one ticket asks?
- **The discipline.** I entered Precision, and approved a design that refuses unclear input instead of guessing.
- **Two separate halves.** I had different tools write the engine and the checker in separate sessions, so that one could catch the other's mistakes.
- **Fresh reviewers.** I had each half audited, and the whole project judged, by chats that had not worked on it.

**Who wrote what, and who checked it**

| Part | Written by | Checked by |
|---|---|---|
| Engine | Codex, without seeing the checker | The checker on every run, and a separate Codex audit |
| Checker | Claude Code, without reading the engine | A separate Codex audit |
| Command line, README, other tests | Claude Code | A fresh Codex chat, as a judge |
| `tests/hostile/` | Codex, from the contract alone | Run against the finished program |
| Spec | Mostly GPT-6.3 Astra | Claude Code, against Cisco's documentation |

**What the checking caught**

- ChatGPT wrote 100 test cases from the spec. 99 matched the program, and the other one showed a gap in the spec, now settled as ruling 12.
- The checker's audit found two small bugs and 13 gaps in its tests. The engine's audit found no wrong answer, but some short lists got no answer at all. Both were fixed.
- The last review showed that a bug in the engine could change the input the checker reads. Each half now gets its own copy, and that bug is one of the 12 the tests plant.

The demo video's voice is from ElevenLabs. Claude Code and Codex built the video from real runs of the program.

I can explain how every part works.

## Limits

**What it reads:** one named, extended IPv4 access list per file. Both lists must have the same name, in the same case. Lines use `permit` or `deny`, then `ip`, `tcp`, `udp` or `icmp`, with addresses as `any`, `host` or a contiguous wildcard and an optional destination port as `eq` or `range`. `remark`, `log` and `log-input` are accepted and do not affect decisions.

**What it refuses:** standard and IPv6 lists, lists that have a number instead of a name (numbered lines inside a named list are fine), source ports, port names other than `www`, ICMP types, `established`, fragments, time ranges, object groups and a whole device configuration. To print a single list on a router, use `show running-config | section ^ip access-list extended WEB$` with your list's name.

**Size:** up to 1 MiB and 4,096 lines per list, counting comments and blank lines, up to 4,096 bytes for a ticket or packet, and 5 seconds of work per run, not counting the wait for an input to arrive. On my laptop (Intel i5-10210U, Python 3.14), `tools/benchmark.py` gets answers for 2,000-line lists in about 0.9 s and 4,000-line lists in about 1.8 s. Its lists are easy ones. The number of regions depends on how the rules cross more than on how many there are. The hardest lists are blocklists, because blocked sources, destinations and ports multiply: 20 of each, scattered, and a `permit ip any any`, 61 lines in all, need more than the limit of 20,000. The result is then `INDETERMINATE` with exit 3. Long lists of overlapping networks can run out too.

**What the tests cannot prove:**

- The results have not been compared with a real router. The rules come from Cisco's documentation, linked in the spec.
- Both halves were written from the same spec, so a mistake in the spec would be in both. They also use a similar method to find the first match quickly. The brute-force tests are there to catch a shared mistake, but they use small lists.
- A verified answer is about the files you gave it. It cannot tell you whether those files match what is on the router.

## Related work

[Batfish](https://batfish.readthedocs.io/en/latest/notebooks/differentialQuestions.html) compares whole network configurations, and [Tufin SecureChange](https://forum.tufin.com/support/kc/latest/Content/UseCases/SecurityPolicyChangeManage/security_policy_auto_change_request_verify.htm) checks whether a change request was implemented. aclproof does much less. What it adds is a proof you can check without trusting the program that wrote it, offline and with nothing to install.

## Licence

MIT. See [LICENSE](LICENSE).
