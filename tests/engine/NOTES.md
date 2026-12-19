# Milestone 4

- Read the brief, milestone, test gaps, specification and interface on engine at 6d04307. Kept this log under tests/engine to respect the two allowed paths.
- Checked the BranchOut fixture against all three files. Both policies miss 8443 and old line 24 alone grants 8000, the lowest changed port. Both apply at address pair (0, 0).
- Before changing the engine, reproduced the leaf limit on BranchOut and on 100 distinct ports. The shared-port case exceeded the 305-leaf construction by three.
- Added 50 seeded pairs with nested networks and distinct or shared services. Enumerated 768 representative packets per pair for each of diff and check.
- Minimizing duplicated rules first answered 904 of 905 benchmark inputs. Counting only active shared edges still left one mixed-sorted list unanswered.
- Scored each interior edge by the larger child count plus duplicated rules minus active rules with that boundary. Ties favor fewer duplicates, then the original axis and endpoint order. Charged each cut lookup under §4.5.
- Compared all 50 rows on Python 3.14.4 against before.txt. Unanswered inputs fell from 157 to 0 of 905. Of 42 comparable maxima, 38 fell and all four 2,000-line rows held steady. Only the nested-sorted 400 median rose (13,580 to 14,008). Slowest call took 1.15 s.
- Part 1 passed 58 tests on Python 3.14.4 and 3.10.20. Both produced the same 10,492-byte BranchOut proof with 146 leaves and both expected witnesses.
- Applied §§4.1–4.3 and the interface to invocation types, lexical priority, sequence size, signs, aliases, clipping and packet multiplicity. Both public entry points now face the refusal cases. All 25 parser tests passed on both versions and detected all 26 in-memory edits tried in this group.
- Simulated expiry before the first byte, on leaf 20,001 and just before returning either public result. Checked a 4.5-second run against the default five seconds. Exercised deferred type names and confirmed plain import on Python 3.12.13. All seven in-memory edits in this group were detected.
- Bounded smaller service grids by hand for §4.5. They caught all 12 edits tried to point detection, median eligibility and score selection. Separate trials with 1,500, 3,500 and 1,800 servers returned CHANGED with 9,006, 7,012 and 18,010 leaves respectively.
- Skipped the old regions.py lines 64–65 start and end weight edits. Each boundary now stores a bit per rule. Repeating a bit cannot change the set.
- Final engine discovery passed all 67 tests on Python 3.14.4, 3.10.20 and 3.12.13. Independently scanned the BranchOut input intervals for all 146 leaves, checking winner references and ticket membership. Checker integration and combined timing remain unverified by design.
