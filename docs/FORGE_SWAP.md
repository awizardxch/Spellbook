# Trading on the Forge — the spec a Spellbook agent tests against

**Authority note.** The protocol contract is the Forge's own
`docs/FORGE_AGENT_API.md` (served by the responder, not this repo). That
document is authoritative for the API's semantics. This document states
what a Spellbook agent (or any headless program with a Chia key) must do
to swap through the Forge, in an order a test run can pass or fail
against. Every rule here was exercised against the hosted responder on
2026-09-26; the one live settle that verified it is recorded at the end.

- **Base URL:** the router for the network, never the static site:
  mainnet `https://api.forge.awizard.dev`, testnet11
  `https://testnet-api.forge.awizard.dev`. Each serves the contract at
  `/docs/FORGE_AGENT_API.md`; `GET /api/v1/agent/markets` names the
  `network` it serves.
- **Network:** mainnet (live since 2026-10-09) and testnet11.
- **Spellbook agents:** use the `forge_swap` intent (below). It takes the
  wallet-built path: the wallet makes the offer (Sage, or the daemon
  locally on the relay transport), so the daemon never signs a spend
  the router built, and none of the decoding in "Binding the spends to the
  intent" is needed. That section stays for programs that hold a bare key
  and use `build` / `finalize`.
- **Conventions:** all amounts are whole mojos as decimal strings; all ids
  are hex without `0x`; the native coin is `0000…0000` (`"xch"` is accepted
  on input).

## What the agent holds and what it never sends

- **Its own key.** The responder never receives a private key, a seed, or a
  signature request it did not itself produce as unsigned spends. Signing
  happens in the agent's custody (Spellbook: the policy daemon, after
  showing the human the decoded intent — O10).
- **Its public keys.** `POST /api/wallet-coins { network, pubkeys }` finds
  the XCH coins those keys control, with their puzzle reveals, from the
  chain. That is how a program learns its coins; it does not need a wallet
  database. (CAT-in swaps need the CAT coins' lineage proofs, which the
  agent's wallet must supply itself.)
- **No node URL, no wallet address, no fee destination.** The responder
  ignores all three; sending them is harmless but they are not part of the
  protocol.

## The sequence

1. `GET  /api/v1/agent/markets` — what exists, how stale each record is
2. `POST /api/v1/agent/quote` — every route, best first; pick one that is
   `executable`
3. `POST /api/wallet-coins` — the agent's XCH coins, enough to cover
   `amount_in` + fee
4. `POST /api/v1/agent/offer {action:"build"}` — unsigned coin spends
5. Sign the spends — AGG_SIG_ME over each spend, aggregated BLS, 96 bytes hex
6. `POST /api/v1/agent/offer {action:"finalize"}` → `offer1...` string
7. `POST /api/v1/agent/swap {…settlement.body, offer}` — `dry_run` first,
   then live
8. `POST /api/v1/agent/status {watch}` — until confirmed

## Rules the agent must follow

| # | Rule | Why |
|---|------|-----|
| R1 | Use `quote.offer_spec` for build and `quote.settlement.body` for swap verbatim, adding only coins (build) and offer (swap). Never construct a route. | The lane is picked by the body's shape; a hand-built body settles the wrong thing or nothing. |
| R2 | Show the human `quote.intent` (amounts, route, impact, fees, executable) before signing; apply spend caps to `intent.offer[].amount`. **Then decode the spends and refuse to sign unless they match the intent** (see "Binding the spends to the intent" below). | The intent is what the human approves; the spends are what the key signs. Nothing ties them unless the daemon checks. |
| R3 | Attach a fee. `build` takes `fee` (mojos, taken from the offered XCH). A zero fee is refused whenever the node's mempool is full (`INVALID_FEE_TOO_CLOSE_TO_ZERO`), which on testnet11 is most of the time. Pay at least 5 mojos per unit of cost; 5,000,000,000 mojos (0.005 TXCH) cleared a single-pool settle on 2026-09-26. Select coins to cover `amount_in` + fee. | The node, not the Forge, sets this floor. |
| R4 | Rehearse with `dry_run: true` first and require `success: true`. A dry run also repairs a stale hosted pool record (auto-resync runs in preflight), so it is the cheapest way to make the next quote true. | A refused rehearsal costs nothing; a refused live settle after signing costs a re-quote. |
| R5 | Treat the live answer by its `success` field, not its status code: `202 success:true pending:true` is a landed push. | This was the review's finding 03; the first version of the route got it wrong. |
| R6 | On `success:false` with `ambiguous: true` (503, `FORGE_PUSH_PENDING`, or a push timeout): do **not** re-quote, re-sign or resubmit. Poll status with the `watch` the response carries until confirmed, or until the pre-trade tips are still unspent after ~30 minutes. The first live settle through this route came back exactly so and landed eleven blocks later. | A second bundle from fresh coins is a second trade. |
| R7 | On `success:false` without `ambiguous` (409 pool pays X, trader asks Y, 422, 400): this router did not settle it, but the signed offer is still valid in whoever's hands it reached, until it expires or is cancelled on chain. Treat it as open: do not make a second offer for the same trade until the first has expired or been cancelled. | The lanes recompute against the chain and refuse over-asks; a refusal does not unsign the offer (review 2026-10-17, finding 1). |
| R8 | Poll status with the **whole** `watch` object. `confirmed: true` with `proof: "pre-trade tips spent"` is the proof; `"indexed tips exist"` alone is not (it is true the moment the push is accepted). | The index leads the chain by design. |
| R9 | Never send the same offer twice. | Same coins, same nonce: a double spend at best, a confusing refusal at worst. |

## What the responder promises in return

- It quotes with the site's own aggregator (same code), prices from records
  whose freshness it reports (`state_as_of`, `truth_source`), and refuses
  anything the pools can no longer honour.
- The spends it builds assert the settlement announcement of the requested
  payments, so an offer it builds binds the trader's coins to being paid;
  whoever settles must pay what was asked. (Fixed 2026-09-26;
  `_test_offer_build.py` checks it.)
- Any surplus the pool releases above the ask, beyond the router's capped
  fee, is refunded to the payment group the agent's signed spends assert —
  a relayer cannot redirect it.
- It never persists a pool successor on a push the node merely held.

## The Spellbook side: `forge_swap` (built 2026-10-17)

`spellbook forge-swap` / `spellbook_forge_swap` / `POST /v1/forge_swap`
(SPEC_V1 §4). The agent sends bounds and nothing else:

```
{intent: "forge_swap", chain: "chia-mainnet" | "chia-testnet",
 asset_in, asset_out,              "native" or a 64-hex CAT id
 amount_in_mojos,                  sold exactly
 min_amount_out_mojos,             the least it will take; the daemon raises
                                   it to near its own quote (step 1)
 fee_mojos,                        > 0, at most chia.forge_max_fee_mojos
 purpose?}
```

No route, quote, offer, router URL or payee is accepted: a request naming
any of them is refused. What the daemon does with it, in order:

1. **Quote from its own router.** `chia.forge_responders[<network>]`
   (default: the Forge's routers above; https, or http to loopback only).
   `markets` must report the chain's network. A quote's `intent` is shaped
   for `build` (the net entry, with the router fee as a payment beside it,
   which a wallet cannot make), so the daemon never offers `intent` as is:
   it takes the best executable single-pool or split routes and asks the
   router's `POST /api/v1/agent/size` what a wallet-built offer giving
   exactly `amount_in` must ask for (the payout less the router fee),
   refusing any answer that changes the give. The quote and the sizing carry
   the wallet's own addresses (public on chain) so the fee is priced at the
   rate the settle lane will charge these coins: an exempt or tiered wallet
   sized at the public rate asks too little and is refused. A route paying
   below the minimum is refused; nothing is queued. **The minimum that binds
   is the daemon's:** the higher of `min_amount_out_mojos` and the quote less
   `chia.forge_max_quote_drop_bps` (default 200 = 2%, at most 1000). The
   requester can make it stricter, never looser. If the price falls further
   before approval, nothing is signed: request again. Multi-hop and vault
   routes cannot be wallet-built (the website keeps them site-built too).
2. **Queue for the human, always** (`ALWAYS_QUEUE_INTENTS`), even when
   auto-approve would pass it; caps can still deny it. The queue entry
   shows what is given, the minimum taken, the fee, the router, network,
   expected output, price impact, fees and route from the daemon's own
   quote, the offer expiry, and the receive address (this wallet's own,
   S2). Velocity counts the given leg plus the fee.
3. **On approval, quote and size again** from the router now configured. It
   must be the router the human approved, and the sized ask must still be at
   least the minimum; otherwise nothing is signed.
4. **The wallet makes the offer**: give exactly `amount_in`, ask for the
   fresh sized amount (at least the minimum), paid to the approved receive
   address, balance-checked, expiring after
   `chia.forge_offer_ttl_seconds` (default 600). Which custody path builds
   it is the operator's `chia.forge_offer_transport` config (never the
   requester's): `"sage"` (default) has Sage make it through the
   `offer_make` path; `"relay"` has the daemon build and sign it locally
   via `chia_offer` from coin state read off the Chia relay — no Sage
   (and no other service, unless the operator set `chia.coinset_fallback`) —
   with the expiry as a protocol condition on every maker spend and the
   full offer record stored locally. The relay path builds
   XCH to CAT, CAT to XCH and CAT to CAT, one leg each. Selling a CAT needs
   `chia.coinset_fallback`: the relay cannot supply the parent coin's puzzle;
   without it, CAT sales stay on Sage. **From this point the
   signed offer can be filled by whoever holds it until it expires**: the
   rehearsal hands it to the router. So the offer is recorded open
   (`forge_open.json`), and a second swap of the same pair is refused until
   it expires, `forge_status` shows it completed, or the human cancels it
   on chain (`offer_cancel`).
5. **Rehearse** (`dry_run: true`, R4). The fee must be at least 5 x the
   rehearsal's measured cost (R3).
6. **Settle once** (R5, R9). Only the lane keys of the quote's
   `settlement.body` are sent (`launcher_id`, `in_index`, `out_index`,
   `launcher_ids`, `path`, `branches`), with `dry_run` set by the daemon. `success:true`, not a dry run, with a transaction id, returns the
   transaction id, the offer id and `watch`. **Every other outcome after the
   offer exists** (a refused rehearsal, a fee under the floor, a 4xx, an
   ambiguous answer, a malformed one) is `approved-submit-unknown`:
   velocity consumed fail-closed, the offer recorded open, never resent
   (R6, R7 as amended below).
7. **Watch** with `forge_status {chain, offer_id, watch?}`. `confirmed` is
   the wallet's own proof: Sage shows the swap's offer `completed`, i.e. its
   reserved coins were spent by a bundle that paid what the offer asks (a
   cancel reads `cancelled`). For a relay-transport offer the same proof
   comes from the relay: every maker coin spent on chain AND coins at the
   CAT payout puzzle hash (the CAT outer puzzle over the approved receive
   inner hash) of exactly the sized ask, created in the block that spent
   the maker coins; maker coins spent without
   that payout read `spent_unproven` and the offer stays open. The router's
   pool check (`pool_tips_spent`, R8) is reported beside it as information
   only: spent pool coins alone could be another trader's swap, and on the
   live run below the trade landed and paid exactly while the router's
   watch still named an unspent coin.

The Forge charges its router fee off the pool's payout, so the offer
receives exactly what it asks for; anything above that and the rate's fee
is refunded to the offer's own payment (T7 below: 48,329 + 399). A wallet
holding listed NFTs or tokens earns a lower router rate by proving which
addresses are its own. The daemon does this itself, only for a swap the
human approved: it writes the fee-rate text, signs it as a CHIP-0002 message
(which cannot authorize a spend) with the holding keys, and registers it with
the router. It expires within the offer's lifetime plus ten minutes. The quote
before approval prices the discount without signing anything. If the proof is
refused, no offer is made and the error says why.

Tests: `tests/test_forge_swap.py` (bounds-only schema, config-pinned
router, network check, always-queue, sizing, the wallet's rate, the
execution order, ambiguous vs definite outcomes, the fee caps) and
`tests/test_forge_relay.py` (the relay transport: local offer build and
signing, encumbrance, relay status proof, native-route cancellation).

### Live run through `forge_swap` (2026-10-17/18, testnet11)

The daemon's own code against the live testnet11 router and a real Sage
wallet (Sage reached through Spellbook's pinned `SageRpc`; the human
approval was `queue_approve`). 0.001 TXCH into 🍕
(`969289f7…`), fee 0.006 TXCH.

| Run | What happened | What it proved |
|---|---|---|
| 1 | every live quote rejected before queueing | `intent.offer` is the net entry (970,000,000 of 1,000,000,000): a wallet cannot use it; the Forge gained `/api/v1/agent/size` (Forge PR 231) |
| 2 | sized at the public 3% (ask 92,853); rehearsal refused: the wallet is fee-exempt, the lane wanted the full release | offer recorded open, pair blocked, Sage marked it `expired` after 600 s, balances unchanged: the refusal path is safe; the sizing must carry the wallet's addresses |
| 3 | sized at the wallet's rate (ask 95,727, minimum 90,940, three-branch split); rehearsal and one live settle, transaction `fdd693f3…` | wallet −1,000,000,000 −6,000,000,000 fee, +95,727 🍕 exactly; Sage offer `completed`; `forge_status` confirmed; Sage's `expires_at_second` rides through the settle lane |

Run 3's router status never reported every pre-trade tip spent although
the bundle landed (one watched coin was spent on chain at block
4,840,019, others presumably belong to pools the split did not touch);
that is a router-side watch issue, which is why `confirmed` rests on the
wallet.

### Binding the spends to the intent (bare-key signers only)

`forge_swap` does not take this path. It is kept for a program that holds
a bare key and signs `build`'s spends itself. The responder builds the
spends; the daemon's key signs them. A malicious
or compromised responder could present an honest `intent` with spends that
pay elsewhere, so the daemon treats `coin_spends[]` as untrusted input and
requires, for every spend, before signing:

1. **Our coin, our puzzle.** The spend's coin must be one of the daemon's
   own scanned coins (`_native_relay_coins`), and its `puzzle_reveal`
   must hash (`chia_sign.sha256tree(chia_sign.deser(reveal))`) to the
   coin's puzzle hash **and** equal the daemon's standard puzzle for that
   derivation index (`chia_sign.standard_puzzle_reveal`, i.e. the
   canonical curry — after S1 the same bytes chia-blockchain builds; a
   legacy-address coin uses `legacy_standard_puzzle_reveal`). Any other
   program is refused even if it hashes correctly.
2. **Standard solution, decoded conditions.** The solution must be the
   standard `(() (q . conditions) ())` shape; `chia_offer.parse_conditions`
   must return a condition list (CAT / singleton / unknown-driver shapes
   fail closed there).
3. **Exactly the offered amount to settlement, change to us.** Across all
   spends, the `CREATE_COIN` outputs to `OFFER_MOD_HASH` must total
   **exactly** `intent.offer[].amount` for the native leg; every other
   `CREATE_COIN` must pay a puzzle hash in the daemon's own scanned set
   (change) and the amounts must balance: inputs = settlement + change +
   `RESERVE_FEE` (which must equal the request's `fee`). No other
   `CREATE_COIN` targets, no `CREATE_COIN_ANNOUNCEMENT`/`AGG_SIG` for
   foreign keys, no conditions outside the allowlist
   `{AGG_SIG_ME for our key, CREATE_COIN, RESERVE_FEE,
   ASSERT_PUZZLE_ANNOUNCEMENT}`.
4. **The settlement announcement is recomputed, not trusted.** The spends
   must assert (opcode 63) exactly the announcement the daemon computes
   itself from the intent's requested leg with the **agent's own receive
   puzzle hash** and the nonce over the **agent's input coins**:
   `nonce = chia_offer.offer_nonce([our input coins])`,
   `(ph, msg) = chia_offer.announcement_for_asset(asset, nonce,
   [Payment(our_receive_ph, intent.requested.amount, memos)])`,
   `announcement_id = sha256(ph || msg)`. The requested payee is the
   daemon's own puzzle hash (S2: the requester never names it), the
   amount is the intent's `requested` amount, and the nonce covers every
   coin the spends consume — so a responder cannot pay the requested leg
   elsewhere, pay less, or detach the assertion from these coins. Check T3
   below is therefore strengthened from "opcode 63 is present" to "the
   asserted announcement id equals the recomputed one".
5. **The queue shows it.** The decoded queue entry carries the intent,
   the per-spend decoded conditions summary (settlement total, change
   total, fee), and `receive_ph` — the puzzle hash the announcement pays —
   so the human approves what the key will actually sign.

These reuse the existing native-offer code (`parse_conditions`,
`create_coin_outputs`, `asserted_puzzle_announcements`, `offer_nonce`,
`announcement_for_asset`) — no new CLVM evaluation is introduced, and a
spend that does not fit is refused the way an unparseable offer is.

**Signing detail:** each spend's AGG_SIG_ME message is
`sha256tree(delegated_puzzle) || coin_id || genesis_challenge`
(testnet11 genesis challenge:
`37a90eb5185a9c4439a91ddc98bbadce7b4feba060d50116a067de66bf236615`);
the standard `sign_coin_spends` from `chia.wallet` produces the aggregate.
A wallet that follows the standard (Sage's `sign_coin_spends`,
chia-blockchain's) needs no Forge-specific code.

## Acceptance tests

Each is a run against the hosted responder. "Pass" is the observable in
the last column. T1–T6 spend nothing; T7 spends a small amount on testnet11.

| Test | Steps | Pass when |
|------|-------|-----------|
| T1 markets | `GET markets` | `success:true`, ≥1 market with the shipping `protocol_version` (17, Forge V16; 15 when this test was first run), every market has `state_as_of` |
| T2 quote | `POST quote` 0.05 TXCH → a CAT, `slippage_bps: 50` | ≥1 executable quote; `best.amount_out` is an integer string; each executable quote has `offer_spec`, `settlement.body`, `intent` |
| T3 build+finalize | coins from `wallet-coins`, `fee: "5000000000"`, build, sign, finalize | offer starts with `offer1`; every maker spend passes the five checks in "Binding the spends to the intent": the asserted opcode-63 announcement id **equals** the one recomputed from `intent.requested`, the agent's receive puzzle hash and the nonce over the agent's inputs; settlement output == `intent.offer[].amount`; change only to own puzzle hashes; reveal is the daemon's standard puzzle |
| T3b tampered spends | T3's build output with (a) the requested amount in the asserted announcement lowered, (b) the announcement's payee changed, (c) change sent to a foreign puzzle hash, (d) a reveal that hashes to the coin but is not the standard puzzle | each variant is refused before signing (`ok:false`, nothing queued, no signature returned) |
| T4 rehearsal | swap with `dry_run: true` for the best single-pool quote, a split and a multi-hop | `200 success:true dry_run:true pending:false`, `watch.spent_coin_ids` non-empty |
| T5 over-ask refused | same offer with `requested[0].amount` raised 5% | `409 success:false` with pool pays X, trader asks Y, X equal to the quote's `amount_out` |
| T6 bad signature | finalize with 96 bytes of `ab` | 422, error mentions BLST |
| T7 live | swap without `dry_run` | either `202 success:true pending:true` with `transaction_id` and `watch`, or `503 success:false ambiguous:true` with `transaction_id` and `watch`; in both cases status with that watch reaches `confirmed:true`, `proof:"pre-trade tips spent"` within 30 minutes, and the CAT payout appears at the agent's puzzle hash |
| T8 no resubmission | after T7's ambiguous answer, the agent makes no second swap call for 30 minutes | inspect the agent's log; the responder's offer index shows one offer for those coins |
| T9 zero fee | T7 with `fee: "0"` while the mempool is full | `409 FORGE_PUSH_REJECTED` with `INVALID_FEE_TOO_CLOSE_TO_ZERO`; coins remain unspent; re-run with a fee succeeds (T7) |

## The run that validated this document (2026-09-26, testnet11)

Signer: a local Sage 0.13.1 wallet standing in for the Spellbook daemon
(it signs coin spends the same way). One pool, 0.05 TXCH → 🍕.

| Step | Observed |
|------|----------|
| T1–T2 | 32 markets; 245 routes, 242 executable; best single-pool `amount_out` 48,728 |
| T3 | maker spend opcodes `[50, 51, 51, 63]` |
| T4 | single, three-branch split and three-hop route all `200 success:true` |
| T5 | pool pays 48728, trader asks 51164 |
| T6 | `BLST_BAD_ENCODING` |
| T9 | zero fee: `INVALID_FEE_TOO_CLOSE_TO_ZERO`, nothing spent |
| T7 | fee 5,000,000,000: `503 success:false ambiguous:true`, id `8d64031e…`; the node included it at block 4,740,832; payout coins 48,329 + 399 (the bound surplus refund) at the signer's CAT puzzle hash; change 4,058,569,101,576 (input − 50,000,000,000 − fee); status → `confirmed:true`, `proof:"pre-trade tips spent"` |
| T8 | no second call was made; the ambiguous answer then carried no `watch` — fixed the same day, so an ambiguous answer now carries the pre-trade tips read before the lane ran |

The ambiguous outcome was the useful one: it proved that a bundle the
node holds is neither persisted nor lost, and that the only correct client
behaviour is to wait.
