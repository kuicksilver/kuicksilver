# Kuicksilver — the orders of a path's validation

Date: 2026-12-16. Status: living document, updated with each change it describes.

A path's validation can start, wait and switch in many orders. This page lists them, with the state each one starts
from, the event, what the core does, and the RFC 9000 clause it answers to. `PathValidationOrderTest` (kuicksilver-quic,
commonTest, package `io.kuicksilver.quic.core`) drives one row per order and holds every row to the same invariants.

Scope: the server's paths, where the states below meet (rows 1 to 16, P, U and Z1 to Z8), and the client orders that share their
code: a client's probe spaced after the path's last challenge, and a client's probe waiting for an ID (rows C1 to C3). A
client's other orders (its preferred-address move, its own migration API) are covered by their own tests.

## The invariants

| Invariant | RFC 9000 |
|---|---|
| No more than three times the bytes received from an address goes there before it is validated. | §8.1 |
| No datagram goes to a path's address without a peer connection ID usable there. | §9.5 |
| No PATH_CHALLENGE goes to a path sooner than a PTO after the previous one there, the PTO when it leaves. The one exception is the full-size PATH_CHALLENGE after an undersized challenge's answer, which §8.2.1 requires ("MUST perform a second path validation"). | §8.2.1 |
| A validation is abandoned at its first PATH_CHALLENGE plus the validation timeout, neither later nor sooner (its start plus the timeout when none could leave). The timeout is the largest seen while the validation runs, at its challenges and at the repeats the PTO gap defers: three times the larger of the current PTO and a new path's, capped at three times the timeout at the first challenge. | §8.2.1, §8.2.4 |
| One validation runs at a time: a row has at most one outcome. | §8.2 |
| The outcome has the right reason: `NoSpareConnectionId` only while no ID is usable, `ValidationTimeout` only after a PATH_CHALLENGE left, `AntiAmplificationLimit` only when none could. | §8.1, §8.2.4, §9.5 |

## The state

- **W**, `waitsForPeerCid`: the server's active path after a revert onto an address the client left; it sends nothing until
  the client gives an ID (§9.5, §9.3.2).
- **O**, `revalidateOnceSending`: a revert's re-validation of W's address, started once the path can send.
- **D**, `probeWaitsUntil`: an application probe waiting for the path to be able to send, up to the validation timeout.
- **R**, `revalidateAt`: the §9.3.3 re-validation of a path the client left, deferred to a PTO after that path's last
  PATH_CHALLENGE (§8.2.1).
- **A**, `awaitingCid`: a validation of a path other than the active one that waits for an ID of its own.
- **L**: the path's last PATH_CHALLENGE (`lastChallengeAt`).

## The orders

| # | State | Event | Action | RFC 9000 | Row |
|---|---|---|---|---|---|
| 1 | W, D | The client moves away; L older than a PTO | The §9.3.3 validation starts at once and carries the probe | §9.3.3 | 1 |
| 2 | W, D | The client moves away within a PTO of L; R before D | R set; the validation starts at R and clears D | §9.3.3, §8.2.1 | 2 |
| 3 | W, D | As 2, R after D | At D the probe waits for R; the validation starts at R | §8.2.1 | 3 |
| 4 | Left, R and D set | The client comes back before D | The probe's validation starts with the switch; its first PATH_CHALLENGE waits for L + PTO | §8.2.1 | 4 |
| 5 | Left, D moved to R | The client comes back between D and R | As 4 | §8.2.1 | 5 |
| 6 | W, D | A switch away with no §9.3.3 validation, within a PTO of L | The probe's validation starts at once; its first PATH_CHALLENGE waits for L + PTO, and the validation timeout runs from it | §8.2.1, §8.2.4 | 6 |
| 6b | As 6 | The active path's PTO grows during the wait | The first PATH_CHALLENGE waits for L plus the PTO when it would leave | §8.2.1 | 6b |
| 6c | A new client address, validating | The active path's PTO grows right after the first PATH_CHALLENGE | The repeats wait for the larger PTO and the deadline moves to the first challenge plus the larger timeout: three challenges still leave | §8.2.1, §8.2.4 | 6c |
| 6d | As 6c | The peer raises the PTO before every repeat timer (RTT samples of the time since the first challenge plus 1 s) | The repeats keep waiting, but the deadline stops at the cap, the first challenge plus 3 × the timeout then (9.2 s): the validation ends | §8.2.4 | 6d |
| 6e, 6f | As 6d | As 6d in 50 ms steps, with a lead of 1 s and of 30 ms | As 6d | §8.2.4 | 6e, 6f |
| 6g | As 6d, the peer's max_ack_delay 16383 ms | As 6e | As 6d, the cap about 156 s (a VT of 52 s at the first challenge) | §8.2.4 | 6g |
| 7 | Left, no ID for it | Polls | A: nothing goes to the address; `NoSpareConnectionId` after the validation timeout | §9.5, §8.2.4 | 7 |
| 8 | A | NEW_CONNECTION_ID | The validation starts afresh with the ID | §9.5 | 8 |
| 9 | A | The client comes back to the path | The validation starts afresh with the current ID | §9.5, §8.2.1 | 9 |
| 10 | A | The client's packets there make the current ID usable (Kept) | The validation starts afresh with it, at that packet (`resumeOnceSendable`) | §9.3.3, §9.5 | 10 |
| 10b | A | A spare reserved elsewhere is given back unused | The validation starts afresh at the next poll (`resumeSendableWaiters`) | §9.3.3, §9.5 | 10b |
| 10c | A | As 10b, and a PATH_RESPONSE owed from another of our addresses takes the spare in that poll | The wait goes on with its own deadline: the poll resumes waiting validations after the stray responses | §8.2.2, §8.2.4 | 10c |
| 11 | Validating, its ID retired, no spare | Polls | A from the next poll, within the validation period it already had | §8.2.4 | 11 |
| 12 | A | The active path fails (§9.3.2) | The revert; the invariants hold | §9.3.2 | 12 |
| 13 | W, D | No ID within the validation timeout | Only the probe gives up (`NoSpareConnectionId`); the path stays validated and active | §9.5 | 13 |
| 13b | W, D | An ID comes | The probe's validation starts with it | §9.5, §8.2.1 | 13b |
| 14 | W, O, D | Away and back | One validation | §8.2, §8.2.1 | 14 |
| 15 | D moved to R, the path Failed or Unknown at R | — | Unreachable: a path leaves Validated only through a validation, which clears R | — | — |
| 16 | R and D set | The path is removed | Nothing more of the path's: neither timer visits it | — | 16 |
| P | Left, R set, not W | The application probes the path | The validation starts at once; its first PATH_CHALLENGE waits for L + PTO, which is R | §8.2.1 | P |
| U | A new client address with a budget below 1200 bytes | Its undersized PATH_CHALLENGE is answered | A second validation starts at once with a full-size PATH_CHALLENGE | §8.2.1 | U |
| Z1 | A new client address that sent too little for any PATH_CHALLENGE | Polls | Nothing leaves; `AntiAmplificationLimit` at the start plus the validation timeout | §8.1, §8.2.4 | Z1 |
| Z2 | As Z1 | The address sends more | The first PATH_CHALLENGE leaves and starts the validation's period and its repeats | §8.2.1, §8.2.4 | Z2 |
| Z3 | As Z1 | A datagram from the address late in the period, after the backoff's last timer before the deadline | The first challenge stayed pending: it leaves with the budget, as Z2 | §8.1, §8.2.4 | Z3 |
| Z4 | As Z1, a PTO of 3 ms | Polls | The repeat timer keeps its backoff while the budget holds the first challenge: a few dozen firings, not one per PTO | §8.1 | Z4 |
| Z5 | As Z4, with L from an earlier validation; late in the period the PTO grows so the gap from L ends just before the deadline, the backoff's next firing after it | A datagram brings the budget inside that gap | The repeat timer is set to L + PTO: the first challenge leaves when the gap ends | §8.1, §8.2.1, §8.2.4 | Z5 |
| Z6 | A download moved to a new address that only acknowledges: each ACK allows about 105 bytes and stream data always waits for them | The first PATH_CHALLENGE is lost | Each repeat falls due with too little budget left, stays pending and leaves before the data with the next ACK: three challenges at 0, 1 and 2 PTO | §8.1, §8.2.4 | Z6 |
| Z7 | A path that is not the active one, its budget spent on the first challenge | A repeat falls due; later a datagram from the address | The repeat leaves with that datagram, not at the repeat timer's next firing | §8.1, §8.2.4 | Z7 |
| Z8 | As Z7 | The PTO grows while the budget holds the repeat, then a datagram brings the budget | The repeat waits for the rest of the gap, L plus the larger PTO | §8.1, §8.2.1 | Z8 |
| C1 | A client's validated path, within a PTO of L | The application probes it | The first PATH_CHALLENGE waits for L + PTO; three or more leave before the validation fails | §8.2.1, §8.2.4 | C1 |
| C2 | A client's new path, no spare ID of the server's | The application probes it, then NEW_CONNECTION_ID | A, then the validation starts afresh with the ID | §9.5 | C2 |
| C3 | As C2 | A spare reserved elsewhere is given back unused | The validation starts afresh at the next poll | §9.5 | C3 |

Every validation's first PATH_CHALLENGE waits for L + PTO (`spaceFirstChallenge`, called by `startValidation`), whatever
starts it: a switch, a probe, a wait for an ID that ended, or the server validating an address once more after a validation
of the active path timed out (§9.3, a peer address seen recently; rows 9, 13b and 14). The one exception is the full-size
validation an undersized challenge's answer calls for (§8.2.1): that challenge was answered, so the next one repeats no
unanswered probe. Each repeat waits a PTO from the challenge sent, not from the validation's start, and every gap is
measured with the PTO when the challenge would leave (the active path's, which changes with a move or an RTT sample).

A validation's period runs from its first PATH_CHALLENGE (§8.2.1: "To initiate path validation, an endpoint sends a
PATH_CHALLENGE frame"), however late that leaves: spaced after L, held by the anti-amplification limit, or with no poll
sooner. A challenge the anti-amplification limit holds, first or repeat, stays pending and leaves with the datagram that
raises the address's budget, ahead of any data that would take it, however late in the period; the repeat timer keeps its
backoff meanwhile. Three challenges, at 0, 1
and 2 PTO from the first one, then leave before the validation fails while the PTO allows (§8.2.4: the timeout "allows for
multiple PTOs to expire prior to failing path validation"). When the PTO grows after the first challenge, the repeats wait
for the larger PTO (§8.2.1), and the deadline moves with it, at every repeat sent and at every repeat the gap defers, to the
first challenge plus three times the larger PTO (§8.2.4: "the current PTO"; `Path.firstChallengeAt`,
`extendForCurrentPto`). The deadline never comes closer, and it is capped: never past the first challenge plus three times
the validation timeout at that challenge (`Path.firstValidationTimeout`), at least 9.2 s and about 156 s with the largest
max_ack_delay. The PTO is the peer's to raise, so without the cap a peer that raised it before every repeat could hold a
validation open with one challenge sent (§8.2.4: "SHOULD abandon path validation based on a timer"). A challenge sent after
the deadline, first or repeat, does not move it. A challenge the budget held, and whose §8.2.1 gap grew with the PTO
meanwhile, leaves when the gap ends: the repeat timer is set to that time (`spaceHeldChallenge`). The validation in flight is kept
per address, its challenges, their schedule and the last challenge's time, on the handshake-time move that opens or swaps
the candidate: that move leaves it with the address it moved from, so a PATH_RESPONSE to a challenge sent there still
validates that address (§8.2.3; `Path.swapChallengesWith`, HandshakeRebindGapsTest). A move to a third address, or one
where `paths.add` returns null, forgets the challenges in flight (§9.3: an endpoint "can abandon any path validation for
other addresses"), and the first challenge to the new address stays spaced from the earlier one. That spacing is a
§8.2.1 SHOULD that only delays a challenge, never sends one early.
