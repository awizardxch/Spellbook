#!/usr/bin/env python3
"""spellbookd — the Spellbook policy daemon. SPEC §4, O10.

Listens on a Unix domain socket (peer-credential checks). Localhost HTTP
is the specified fallback; this build implements the socket path.

Protocol: newline-delimited JSON per connection.
  request:  {"token": "<hex>", "route": "<name>", "params": {...}}
  response: {"ok": true, ...} | {"ok": false, "error": "..."}

Real in this build: token auth, per-role peer-UID enforcement (when
configured), routing, policy evaluation, the decision ledger, a persistent
spend queue, 24h velocity accounting rebuilt from disk, the §2 KDF
(third implementation — reproduces vectors/vectors.json), labeled
addresses, EVM testnet submission (build/sign/broadcast with pre-broadcast
verification; mainnet refuses without explicit config), live EVM balances,
Chia/XCH submission via Sage RPC (daemon-spawned `sage rpc start`, local
mTLS with the server certificate pinned, login by a locally derived
fingerprint after one-time `spellbook sage-provision`, testnet11;
chia-mainnet refuses without the explicit flag), live XCH balances, and
Ed25519 identity signing behind the S1 gate (Option B adopted).

Nothing here touches mainnet without the explicit mainnet_submit_enabled flag.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import traceback
import urllib.parse

from spellbook import chia, chia_relay, evm, kdf, sign as spellsign
from spellbook import chia_offer, chia_sign
from spellbook import doctor as doctor_mod
from spellbook import solana as solana_mod
from spellbook import version as version_mod
from spellbook.config import (DEFAULT_FORGE_MAX_QUOTE_DROP_BPS, load_config,
                              load_policy)
from spellbook.ledger import Ledger
from spellbook.policy import evaluate, over_cap, policy_key
from spellbook.seed import header_lines, load_seed
from spellbook import seedrole
from spellbook import tokens as token_auth
from spellbook import dex as dex_mod
from spellbook import forge as forge_mod
from spellbook import abi as abi_mod


class DashboardSignWindow:
    """Sliding one-minute cap for sign_dashboard_challenge (pure, testable)."""

    def __init__(self, per_minute: int, clock=time.monotonic):
        if (isinstance(per_minute, bool) or not isinstance(per_minute, int)
                or per_minute < 1):
            raise ValueError("per_minute must be a positive integer")
        self.per_minute = per_minute
        self._clock = clock
        self._stamps: list[float] = []

    def allow(self) -> bool:
        now = self._clock()
        self._stamps = [t for t in self._stamps if now - t < 60.0]
        if len(self._stamps) >= self.per_minute:
            return False
        self._stamps.append(now)
        return True


REQUEST_ROUTES = {
    "request_spend", "queue_read", "status", "addresses", "doctor",
    "ledger_read", "sign_musebook_request", "sign_dashboard_challenge",
    "chia_read",
    "offer_make", "offer_take", "offer_cancel",
    "offer_import", "offer_combine",
    "forge_swap", "forge_status",
    "nft_mint", "nft_update", "nft_collection_update", "nft_redownload",
    "nft_assign_did",
    "did_create", "did_update", "did_transfer", "did_normalize",
    "option_mint", "option_update", "option_transfer", "option_exercise",
    "cat_issue", "cat_update",
    "clawback_finalize",
    "coin_combine", "coin_split", "coin_autocombine",
    "bulk_send", "multi_send",
    "message_sign",
    "dex_swap", "dex_lp_add", "dex_lp_remove", "dex_lp_claim", "dex_venues",
    "contract_deploy", "contract_call", "contract_call_view",
}
APPROVE_ROUTES = {
    "queue_approve", "queue_reject", "publish_directory_entry",
    "mint_sign_ref",
    # offer_delete drops Sage's LOCAL record of an offer — not an on-chain
    # cancel. For an offer this wallet made, that record is the only
    # handle offer_cancel has while the offer string stays valid in the
    # wild, so a requester must not be able to make a live offer
    # uncancellable: the human (approve token) decides deletes.
    "offer_delete",
}
# Routes that still answer while the install is BACKUP-PENDING (review S-16):
# reads, identity signing for the dashboard/musebook (no wallet key), and
# rejecting a queued item. Every other route moves, encumbers or signs for
# funds and is refused until the human has proven the paper backup.
BACKUP_PENDING_ROUTES = {
    "status", "addresses", "doctor", "queue_read", "ledger_read",
    "chia_read", "dex_venues", "contract_call_view", "forge_status",
    "sign_musebook_request", "sign_dashboard_challenge",
    "queue_reject",
}
# Intents that never auto-approve, whatever auto_approve_below says. Policy
# caps still deny them; a human always sees them. offer_cancel and
# message_sign queue on their own routes; these go through _run_fund_intent.
ALWAYS_QUEUE_INTENTS = {
    "option_exercise", "option_transfer", "did_transfer", "nft_assign_did",
    # A Forge swap sends the wallet's offer to a third-party router: the
    # human authorizes the venue and the bounds per transaction.
    "forge_swap",
}

# v1 transfer schema — plain transfers only (S13). Unknown fields are
# rejected; anything shaped like a contract call is denied, not coerced.
SPEND_FIELDS = {"chain", "destination", "asset", "purpose"}
AMOUNT_FIELDS = {"amount_mojos", "amount_wei", "amount_lamports"}

# Offer intent schemas. make/take/cancel move or encumber funds, so they
# travel the same queue/approval/ledger/velocity path as transfers, with
# an explicit "intent" discriminator (S13: unknown shapes are rejected,
# never coerced into transfers).
OFFER_MAKE_FIELDS = {"intent", "chain", "offered", "requested", "fee_mojos",
                     "purpose", "expires_at_second", "receive_address"}
OFFER_TAKE_FIELDS = {"intent", "chain", "offer", "fee_mojos", "purpose",
                     "_give"}
OFFER_CANCEL_FIELDS = {"intent", "chain", "offer_id", "offer_ids",
                       "fee_mojos", "purpose", "_offered"}

# A swap on the Forge (Chia AMM, docs/FORGE_SWAP.md): the requester names
# BOUNDS only — what to sell, exactly how much, the least it will take, and
# the fee. No route, no quote, no router URL, no payee: the daemon quotes
# from the router in its own config, Sage makes the offer, and the payee is
# this wallet's own address.
FORGE_SWAP_FIELDS = {"intent", "chain", "asset_in", "asset_out",
                     "amount_in_mojos", "min_amount_out_mojos", "fee_mojos",
                     "purpose"}
FORGE_STATUS_FIELDS = {"chain", "offer_id", "watch"}

# Full Sage wallet surface: every fund-moving Sage endpoint is a queued
# intent with an explicit schema (S13: unknown shapes are rejected, never
# coerced). Local-only metadata ops are direct routes, not queue items.
NFT_MINT_FIELDS = {"intent", "chain", "mints", "did_id", "fee_mojos",
                   "purpose"}
DID_CREATE_FIELDS = {"intent", "chain", "name", "fee_mojos", "purpose"}
DID_TRANSFER_FIELDS = {"intent", "chain", "did_ids", "destination",
                       "fee_mojos", "purpose", "clawback_at"}
DID_NORMALIZE_FIELDS = {"intent", "chain", "did_ids", "fee_mojos", "purpose"}
OPTION_MINT_FIELDS = {"intent", "chain", "expiration_seconds", "underlying",
                      "strike", "fee_mojos", "purpose"}
OPTION_TRANSFER_FIELDS = {"intent", "chain", "option_ids", "destination",
                          "fee_mojos", "purpose", "clawback_at"}
OPTION_EXERCISE_FIELDS = {"intent", "chain", "option_ids", "fee_mojos",
                          "purpose"}
CAT_ISSUE_FIELDS = {"intent", "chain", "name", "ticker", "amount_mojos",
                    "revocable", "fee_mojos", "purpose"}
NFT_ASSIGN_DID_FIELDS = {"intent", "chain", "nft_ids", "did_id",
                         "fee_mojos", "purpose"}
CLAWBACK_FIELDS = {"intent", "chain", "coin_ids", "fee_mojos", "purpose"}
COIN_COMBINE_FIELDS = {"intent", "chain", "coin_ids", "fee_mojos", "purpose"}
COIN_SPLIT_FIELDS = {"intent", "chain", "coin_ids", "output_count",
                     "fee_mojos", "purpose"}
COIN_AUTOCOMBINE_FIELDS = {"intent", "chain", "asset", "max_coins",
                           "max_coin_amount", "fee_mojos", "purpose"}
BULK_SEND_FIELDS = {"intent", "chain", "asset", "addresses", "amount_mojos",
                    "fee_mojos", "purpose", "memos"}
MULTI_SEND_FIELDS = {"intent", "chain", "payments", "fee_mojos", "purpose"}
MESSAGE_SIGN_FIELDS = {"intent", "chain", "address", "public_key",
                       "message", "purpose", "sign_type",
                       "human_approval_ref", "fee_mojos"}

# DEX intents (SPEC §10 v2 — approved by Speechless 2026-09-23): bounded
# swap / LP-add requests. The queue holds BOUNDS (tokens, exact sell
# amounts, minimum buy, slippage, deadline) — never raw calldata. The
# daemon fetches the firm venue quote at execution time and refuses to
# sign unless it fits the approved bounds. Unknown shapes are rejected
# (S13), never coerced.
SWAP_FIELDS = {"intent", "chain", "venue", "sell_token", "buy_token",
               "sell_amount_wei", "min_buy_amount_wei", "max_slippage_bps",
               "purpose", "deadline_sec"}
LP_ADD_FIELDS = {"intent", "chain", "protocol", "router", "token_a", "token_b",
                 "amount_a_wei", "amount_b_wei", "amount_a_min_wei",
                 "amount_b_min_wei", "fee", "tick_lower", "tick_upper",
                 "purpose", "deadline_sec",
                 # v4-only: PositionManager + Permit2 + pool key + liquidity
                 "position_manager", "permit2", "tick_spacing", "hooks",
                 "liquidity"}
LP_REMOVE_FIELDS = {"intent", "chain", "protocol", "router",
                    "position_manager", "pair", "token_a", "token_b",
                    "token_id", "liquidity", "amount_a_min_wei",
                    "amount_b_min_wei", "burn_nft", "purpose", "deadline_sec"}
LP_CLAIM_FIELDS = {"intent", "chain", "protocol", "router",
                   "position_manager", "token_a", "token_b", "token_id",
                   "purpose", "deadline_sec"}

# Contract-interaction intents (SPEC §10 v3). The queue holds DECODED
# fields — never raw calldata or init code. Calldata is always built at
# execution time from these fields via spellbook.abi, and the signed tx
# is re-checked against them before broadcast. method_abi / constructor_abi
# are caller-supplied ABI fragments; the daemon never fetches ABIs from
# external sources. No fee_mojos: EVM value moves as value_wei only.
CONTRACT_DEPLOY_FIELDS = {"intent", "chain", "bytecode", "constructor_args",
                          "constructor_abi", "value_wei", "gas_limit",
                          "purpose"}
CONTRACT_CALL_FIELDS = {"intent", "chain", "contract", "method", "method_abi",
                        "args", "value_wei", "gas_limit", "purpose"}
CONTRACT_CALL_VIEW_FIELDS = {"intent", "chain", "contract", "method",
                             "method_abi", "args"}

# EVM gas-price headroom, in basis points over the node's quoted price.
# Signing is legacy type-0 (see evm.py): on EIP-1559 chains the node reads
# the legacy gasPrice as maxFeePerGas and rejects the submission when the
# block base fee lands above it ("max fee per gas less than block base
# fee"). A quote taken seconds before submission can already be stale, so
# every EVM submission goes through _evm_gas_price() below. 25% headroom
# absorbs normal base-fee movement. Note the cost is real: a legacy tx on
# a 1559 chain pays its full gasPrice (base fee + the rest as tip to the
# block producer), so the bump is kept modest on purpose.
EVM_GAS_PRICE_BUMP_BPS = 2500


def _evm_gas_price(rpc) -> int:
    """Node gas price plus headroom — the single choke point for EVM submissions."""
    return rpc.gas_price_wei() * (10_000 + EVM_GAS_PRICE_BUMP_BPS) // 10_000


def _require_genuine_settler(rpc, settler) -> None:
    """Refuse a 0x swap whose inner contract is not one of 0x's own.

    The recipient and minimum out decoded from the quote bind only if the
    contract that reads them is a real Settler; any other can take the sell
    amount and ignore both. Accepted: the registry's current taker-submitted
    Settler, or the one before it. Anything unclear is a refusal.
    """
    def ask(call):
        raw = rpc.eth_call(dex_mod.SETTLER_REGISTRY, call)
        if not (isinstance(raw, str)
                and re.fullmatch(r"0x0{24}[0-9a-fA-F]{40}", raw)
                and int(raw, 16)):
            raise evm.EvmError(
                "0x's Settler registry gave no address on this chain — "
                "cannot verify the swap contract, nothing was signed")
        return "0x" + raw[-40:].lower()

    if not (isinstance(settler, str) and evm.is_address(settler)):
        raise evm.EvmError("0x swap names no Settler — refusing")
    want = settler.lower()
    try:
        current = ask(dex_mod.SETTLER_OWNER_OF_CALL)
    except evm.RpcErrorReply as e:
        # A revert means 0x paused it: the previous one is no fallback.
        raise evm.EvmError(
            "0x's Settler registry refused the lookup (0x may have paused "
            f"swaps) — nothing was signed: {e}") from e
    if want == current:
        return
    try:
        previous = ask(dex_mod.SETTLER_PREV_CALL)
    except evm.RpcErrorReply:
        previous = None  # there is no earlier one
    if want != previous:
        raise evm.EvmError(
            f"swap contract {want} is not a 0x Settler: 0x's registry lists "
            f"{current} and before it {previous} — nothing was signed")


# Wallet-local metadata routes: direct (no queue, no chain, no funds).
# Each has an explicit schema — S13 rejects anything else.
OFFER_IMPORT_FIELDS = {"intent", "chain", "offer"}
OFFER_DELETE_FIELDS = {"intent", "chain", "offer_id"}
OFFER_COMBINE_FIELDS = {"intent", "chain", "offers"}
CAT_UPDATE_FIELDS = {"intent", "chain", "record"}
DID_UPDATE_FIELDS = {"intent", "chain", "did_id", "name", "visible"}
NFT_UPDATE_FIELDS = {"intent", "chain", "nft_id", "visible"}
NFT_COLLECTION_UPDATE_FIELDS = {"intent", "chain", "collection_id",
                                "visible"}
NFT_REDOWNLOAD_FIELDS = {"intent", "chain", "nft_id"}
OPTION_UPDATE_FIELDS = {"intent", "chain", "option_id", "visible"}

# chia_read op allowlist: strictly read-only. Each entry is (rpc_method,
# [param names]). Anything not listed here is rejected by rt_chia_read, so
# the route can never become a generic RPC passthrough (no spends, no
# signing, no key material, no issuance, no local-record mutation —
# import/delete/combine live behind their own explicit routes).
_CHIA_READ_OPS = {
    # offers (local records / decode only — NOT take/cancel)
    "get_offers": ("get_offers", []),
    "get_offer": ("get_offer", ["offer_id"]),
    "get_offers_for_asset": ("get_offers_for_asset", ["asset_id"]),
    "view_offer": ("view_offer", ["offer"]),
    # coins
    "get_coins": ("get_coins", ["asset_id", "offset", "limit"]),
    "get_coins_by_ids": ("get_coins_by_ids", ["coin_ids"]),
    "get_are_coins_spendable": ("get_are_coins_spendable", ["coin_ids"]),
    "get_spendable_coin_count": ("get_spendable_coin_count", ["asset_id"]),
    "get_asset_coins": ("get_asset_coins",
                        ["kind", "asset_id", "included_locked",
                         "offset", "limit"]),
    "filter_unlocked_coins": ("filter_unlocked_coins", ["coin_ids"]),
    # transactions
    "get_transaction": ("get_transaction", ["height"]),
    "get_transactions": ("get_transactions",
                         ["offset", "limit", "ascending", "find_value"]),
    "get_pending_transactions": ("get_pending_transactions", []),
    "recent_transactions": ("recent_transactions", ["limit"]),
    # assets
    "get_cats": ("get_cats", []),
    "get_all_cats": ("get_all_cats", []),
    "get_token": ("get_token", ["asset_id"]),
    "get_nfts": ("get_nfts", ["offset", "limit", "collection_id", "name"]),
    "get_nft": ("get_nft", ["nft_id"]),
    "get_nft_data": ("get_nft_data", ["nft_id"]),
    "get_nft_icon": ("get_nft_icon", ["nft_id"]),
    "get_nft_thumbnail": ("get_nft_thumbnail", ["nft_id"]),
    "get_nft_collections": ("get_nft_collections",
                            ["offset", "limit", "include_hidden"]),
    "get_nft_collection": ("get_nft_collection", ["collection_id"]),
    "get_dids": ("get_dids", []),
    "get_minter_did_ids": ("get_minter_did_ids", []),
    "is_asset_owned": ("is_asset_owned", ["asset_id"]),
    "get_options": ("get_options", ["offset", "limit"]),
    "get_option": ("get_option", ["option_id"]),
    # system / network
    "get_version": ("get_version", []),
    "get_network": ("get_network", []),
    "get_networks": ("get_networks", []),
    "get_peers": ("get_peers", []),
    "get_xch_usd_price": ("get_xch_usd_price", []),
    "check_address": ("check_address", ["address"]),
    "get_derivations": ("get_derivations", ["offset", "limit", "hardened"]),
    "get_database_stats": ("get_database_stats", []),
    "sync_status": ("sync_status", []),
}


def _run_chia_read_op(daemon, rpc, op: str, p: dict):
    """Dispatch one allowlisted chia_read op against the Sage RPC."""
    method_name, param_names = _CHIA_READ_OPS[op]
    method = getattr(rpc, method_name)
    kwargs = {}
    for name in param_names:
        if name in p and p[name] is not None:
            kwargs[name] = p[name]
    return method(**kwargs)

VELOCITY_WINDOW_S = 24 * 3600

# Chia asset model (SPEC §3b): the `asset` field on a Chia-chain request
# is a real routing signal, not a label.
#   "native"           -> native XCH (Sage or relay transport)
#   64-hex             -> CAT asset id = tree hash of the curried TAIL
#                          (Sage transport only — /send_cat)
#   "nft:<id>"         -> NFT transfer; <id> is the NFT's coin id (64-hex)
#                          or nft1 id. Amount must be 1 (the NFT is a
#                          singleton). (Sage transport only — /transfer_nfts)
_HEX64 = re.compile(r"[0-9a-fA-F]{64}")


def chia_asset_kind(asset: str) -> tuple:
    """Split a Chia asset field into (kind, ref).

    kind is "native" | "cat" | "nft"; ref is the CAT asset id (lowercased
    hex) or the NFT id, None for native. Raises chia.SageError on any
    malformed value so bad assets fail closed at request time.
    """
    if asset == "native":
        return ("native", None)
    if isinstance(asset, str) and _HEX64.fullmatch(asset):
        return ("cat", asset.lower())
    if isinstance(asset, str) and asset.startswith("nft:"):
        ref = asset[4:]
        if ref and (_HEX64.fullmatch(ref) or ref.startswith("nft1")):
            return ("nft", ref)
    raise chia.SageError(
        f"bad chia asset {asset!r}: expected 'native', a 64-hex CAT asset "
        "id, or 'nft:<id>'")


def _forge_result(out: dict, ex: dict) -> None:
    """A settled forge_swap's extras: the offer Sage made, what it asked
    for, what forge_status polls, and how to read the outcome."""
    for key in ("offer_id", "watch", "amount_out_mojos", "note"):
        if ex.get(key) is not None:
            out[key] = ex[key]


def _validate_offer_legs(items, side: str) -> list:
    """Validate one side of an offer intent: [{asset, amount_mojos}].

    Returns [(asset, amount)] with the asset in daemon form ("native",
    64-hex CAT id, or "nft:<ref>" where ref is a 64-hex coin/launcher id
    or nft1 id). NFT legs keep the "nft:" prefix here — the daemon
    resolves them to launcher ids (and checks ownership) via
    _resolve_offer_nft_legs before building the intent. Raises
    chia.SageError on any malformed leg so bad offers fail closed at
    request time.
    """
    if not isinstance(items, list) or not items:
        raise chia.SageError(f"offer {side} must be a non-empty list")
    out = []
    seen = set()
    for it in items:
        if not isinstance(it, dict):
            raise chia.SageError(f"offer {side} leg must be an object")
        asset = it.get("asset", "native")
        amount = it.get("amount_mojos")
        try:
            kind, ref = chia_asset_kind(asset)
        except chia.SageError as e:
            raise chia.SageError(f"offer {side}: {e}") from e
        if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
            raise chia.SageError(
                f"offer {side}: amount_mojos must be a positive integer")
        if kind == "nft":
            if amount != 1:
                raise chia.SageError(
                    f"offer {side}: NFT legs must have amount_mojos 1")
            leg = (f"nft:{ref}", amount)
        else:
            leg = (asset if kind == "native" else ref, amount)
        # Sage sums duplicate legs; policy would judge each alone. Refuse
        # the split at request time, on the native and the Sage path.
        if leg[0] in seen:
            raise chia.SageError(
                f"offer {side}: asset {leg[0][:20]}… listed twice — "
                "merge the legs")
        seen.add(leg[0])
        out.append(leg)
    return out


def _resolve_offer_nft_legs(rpc, legs: list, side: str) -> list:
    """Resolve "nft:<ref>" legs to "nft:<launcher-id>", checking ownership.

    Sage's /make_offer takes the NFT's launcher id as the leg's asset_id;
    the daemon accepts a coin id, launcher id, or nft1 id and resolves it
    here. Raises chia.SageError when the NFT is not in this wallet —
    offering someone else's NFT fails closed.
    """
    out = []
    for asset, amount in legs:
        if not asset.startswith("nft:"):
            out.append((asset, amount))
            continue
        launcher = _resolve_nft_launcher(rpc, asset[4:])
        if not launcher:
            raise chia.SageError(
                f"offer {side}: NFT {asset[4:][:16]}… is not in this "
                "wallet — refusing")
        out.append((f"nft:{launcher}", amount))
    return out


def _resolve_nft_launcher(rpc, ref: str) -> str | None:
    """Launcher id (lowercase hex) for an NFT ref, or None if not owned.

    ref may be a 64-hex coin id, a 64-hex launcher id, or an nft1 id.
    """
    r = (ref or "").strip()
    if r.startswith("nft1"):
        rec = rpc.get_nft(r) or {}
        lid = rec.get("launcher_id")
        return str(lid).lower() if lid else None
    if not _HEX64.fullmatch(r):
        return None
    rl = r.lower()
    for nft in rpc.get_nfts(offset=0, limit=1000):
        if not isinstance(nft, dict):
            continue
        lid = str(nft.get("launcher_id") or "").lower()
        cid = str(nft.get("coin_id") or "").lower()
        if rl in (lid, cid) and lid:
            return lid
    return None


def _summary_legs(summary: dict, side: str) -> list:
    """Convert a Sage OfferSummary's maker/taker legs to [(asset, amount)].

    Sage's summary (sage/src/utils/offer_summary.rs) uses
    {"asset": {"asset_id": <hex>|null, "kind": "token"|"nft"|"did"|
    "option"}, "amount", "royalty", "nft_royalty", "option_assets"};
    asset_id null means XCH. NFT legs come back as "nft:<launcher-id>".

    Policy must see everything the wallet spends, so:
      - on the "taker" side (what WE pay when taking) the `royalty` Sage
        reports for the asset — the NFT royalty the taker also pays, up to
        655.35 % — is added to the leg's amount in the same asset;
      - a leg with `option_assets`, or any kind other than token/nft
        (DID and option singletons), raises: policy cannot price them;
      - the same asset twice raises: Sage sums duplicates, policy never
        sees a leg twice.
    """
    legs = summary.get(side)
    if not isinstance(legs, list):
        raise chia.SageError(f"offer summary has no {side!r} legs: "
                             f"{str(summary)[:200]}")
    out = []
    seen = set()
    for leg in legs:
        if not isinstance(leg, dict):
            raise chia.SageError("offer leg must be an object")
        a = leg.get("asset") or {}
        kind = (a.get("kind") or "token")
        asset_id = a.get("asset_id")
        if leg.get("option_assets") is not None:
            raise chia.SageError(
                "offer leg carries option_assets — option legs are not "
                "supported in offers")
        if kind == "nft":
            if not asset_id or not _HEX64.fullmatch(str(asset_id)):
                raise chia.SageError(
                    f"bad NFT offer leg asset id {asset_id!r}")
            asset = f"nft:{str(asset_id).lower()}"
        elif kind == "token":
            asset = "native" if not asset_id else str(asset_id).lower()
            if asset != "native" and not _HEX64.fullmatch(asset):
                raise chia.SageError(f"bad offer leg asset id {asset_id!r}")
        else:
            raise chia.SageError(
                f"offer leg kind {kind!r} not supported")
        try:
            amount = chia.amount_to_int(leg.get("amount"))
            royalty = chia.amount_to_int(leg.get("royalty", 0) or 0)
        except chia.SageError as e:
            raise chia.SageError(f"bad offer leg amount: {e}") from e
        if amount < 0 or royalty < 0:
            raise chia.SageError("offer leg amount must not be negative")
        if side == "taker":
            # What we pay: the leg plus the royalty Sage adds for it.
            amount += royalty
        if amount <= 0:
            raise chia.SageError("offer leg amount must be positive")
        if asset in seen:
            raise chia.SageError(
                f"offer {side} names {asset[:20]}… twice — refusing")
        seen.add(asset)
        out.append((asset, amount))
    return out


def _merge_legs(legs: list) -> list:
    """Sum [(asset, amount)] per asset, first-seen order. Policy evaluates
    one entry per asset so the per-spend and velocity caps see the total
    the wallet spends, never a split."""
    totals: dict = {}
    for asset, amount in legs:
        totals[asset] = totals.get(asset, 0) + amount
    return list(totals.items())


def _plain_transfer_asset(chain: str, asset) -> str:
    """The one policy/velocity key for a plain EVM or Solana transfer.

    The EVM and Solana transfer executors send only the chain's native
    coin; they never read `asset`. So `asset` must name that native coin,
    or a token-shaped label (e.g. a token address that also keys DEX
    policy) would be judged under the token's limits while native coin
    leaves the wallet. EVM: "native". Solana: "SOL" (the documented
    label) or "native" (the request default), kept as given so existing
    policy keys still match. Raises ValueError otherwise.
    """
    if chain in solana_mod.NETWORKS:
        if asset in ("SOL", "native"):
            return asset
        raise ValueError(
            f"asset {asset!r} is not supported on {chain}: plain transfers "
            "send native SOL only (asset \"SOL\")")
    if chain in evm.CHAINS:
        if asset == "native":
            return "native"
        raise ValueError(
            f"asset {asset!r} is not supported on {chain}: plain transfers "
            "send the native coin only (asset \"native\"); token transfers "
            "have no execution path")
    return asset


def _redacted(req: dict) -> str:
    """Ledger-safe request summary: the bearer token is never written to disk."""
    return json.dumps({"route": req.get("route"), "muse_id": req.get("muse_id"),
                       "params_keys": sorted((req.get("params") or {}).keys())})


def _atomic_write_json(path: str, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)  # atomic on POSIX; also overwrites on Windows


def _refuse_if_locked(seed_path: str, std_seed_path: str | None):
    """A missing seed with a sealed copy present is a LOCKED wallet, not a
    broken one: say so, so the agent asks its human to unlock instead of
    re-installing (which would mint a new wallet and strand the old one)."""
    missing = [p for p in (seed_path, std_seed_path)
               if p and not os.path.exists(p)]
    if not missing:
        return
    from spellbook import sealed
    if os.path.exists(sealed.sealed_path()):
        raise FileNotFoundError(
            "seed is sealed and not unlocked (" + ", ".join(missing) +
            " missing): ask the human to unlock it on the hosted seal page "
            "(`spellbook-ceremony url seal`); the daemon user opens the "
            "envelope they return. Never "
            "re-install over a locked wallet.")


# Too long to read on a card, and useless to a human in full.
_QUEUE_BLOBS = ("bytecode", "offer")


def _queue_details(params: dict) -> dict:
    """Every field of a queued intent, for the human. Nothing is dropped:
    the two opaque blobs are named by length and sha256 instead."""
    return {k: ({"length": len(v),
                 "sha256_of_text": hashlib.sha256(v.encode()).hexdigest()}
                if k in _QUEUE_BLOBS and isinstance(v, str) else v)
            for k, v in params.items()}


class Daemon:
    def __init__(self, config_dir):
        self.config_dir = config_dir
        self.cfg = load_config(config_dir)
        self.policy = load_policy(config_dir)
        for chain, asset in sorted(set(self.policy.auto_approve_below)
                                   - set(self.policy.daily_velocity_cap)):
            print(f"policy.json: auto_approve_below for {chain}:{asset} is "
                  "off until it has a daily_velocity_cap; payments queue",
                  file=sys.stderr)
        self.request_token = token_auth.load_token(os.path.join(config_dir, "request.token"))
        self.approve_token = token_auth.load_token(os.path.join(config_dir, "approve.token"))
        # f-01: secret for daemon-issued message_sign approval refs. Random
        # per process start, never persisted: a restart invalidates any
        # outstanding refs (fail closed). Refs are single-use, 5-minute
        # expiry, and bind the exact request params.
        self._sign_ref_secret = os.urandom(32)
        self._used_sign_refs = set()
        self.ledger = Ledger(os.path.join(config_dir, "ledger.jsonl"))
        self.queue_path = os.path.join(config_dir, "queue.json")
        self.velocity_path = os.path.join(config_dir, "velocity.jsonl")
        # Forge offers made but not proven settled: the signed offer is in a
        # router's hands and fillable until it expires, so a second swap of
        # the same pair waits (forge_swap; review 2026-10-17, finding 1).
        self.forge_open_path = os.path.join(config_dir, "forge_open.json")
        # Mint/issuance gate (six-gate rule): mint_gate.json is written by
        # the human's own tooling, never by the agent and never by any
        # daemon route. It must name the exact canonical digests of the
        # queued intents it authorizes (one-shot: each digest is consumed
        # on first use), bind the network, carry an expiry, and attest all
        # six launch requirements. Read fresh at every execution.
        self.mint_gate_path = os.path.join(config_dir, "mint_gate.json")
        # One-shot consumption record: digests the gate has already
        # authorized. Written by the daemon (mode 600, atomic) — the only
        # daemon-side write in the gate protocol. A digest listed here can
        # never authorize another execution, even if mint_gate.json still
        # names it.
        self.mint_gate_consumed_path = os.path.join(
            config_dir, "mint_gate_consumed.json")
        self._load_queue()
        self._load_velocity()
        # The seed is loaded only to derive addresses/signing keys in-process.
        # It is never logged, never returned by any route, never leaves this
        # process. Real seeds enter only after the §10 phase-1 authorization.
        seed_path = self.cfg.get("seed_path")
        if seed_path:
            _refuse_if_locked(
                seed_path,
                self.cfg.get("std_seed_path")
                if self.cfg.get("key_derivation") == "standard" else None)
        self.seed = load_seed(seed_path) if seed_path else None
        # S-04 / S1: under key_derivation=kdf this seed is the wallet root
        # for every chain. If it is also a Musebook identity seed, whoever
        # holds the identity holds the wallet offline and this daemon is
        # decoration. Refuse to start unless the operator opted in
        # explicitly (allow_identity_seed_as_wallet_root, documented
        # unsafe). Only the file's `#` header lines are inspected here —
        # never the hex. The key derivation itself is unchanged (S1 open).
        seed_file_headers = None
        if seed_path:
            with open(seed_path) as f:
                seed_file_headers = header_lines(f.read())
        self.identity_seed_markers = seedrole.check_wallet_root(
            self.cfg, seed_file_headers)
        # Standard-recovery wallet (SPEC §2b): the 64-byte BIP-39 seed whose
        # keys derive the way stock wallets do (Sage / MetaMask). Required
        # exactly when key_derivation == "standard" — the daemon refuses to
        # start in standard mode without it, so a spend can never silently
        # fall back to KDF keys.
        self.key_derivation = self.cfg.get("key_derivation", "kdf")
        if self.key_derivation not in ("kdf", "standard"):
            raise ValueError("key_derivation must be 'kdf' or 'standard'")
        self.std_seed = None
        self.custody_info = None
        if self.key_derivation == "standard":
            std_seed_path = self.cfg.get("std_seed_path")
            if std_seed_path and os.path.exists(std_seed_path):
                from spellbook.seed import load_std_seed
                self.std_seed = load_std_seed(std_seed_path)
            elif self.cfg.get("sealed_envelope_path"):
                # Passwordless seal: decrypt the ENC2 envelope with the
                # daemon's own ceremony key (S-16) and hold the seed in
                # memory only. Keys survive daemon restarts via
                # re-decryption; the plaintext seed is not written to disk
                # by this path (the envelope is ciphertext).
                self.std_seed = self._load_std_seed_from_envelope()
            else:
                raise ValueError(
                    "key_derivation=standard requires std_seed_path or "
                    "sealed_envelope_path")
        # Forced backup (review S-16): the confirmation in backup.json is
        # bound to this fingerprint of the live signing seed and re-read on
        # every gated request, so `spellbook export` flips the state without
        # a restart. No route writes backup.json.
        from spellbook import custody
        live = self._signing_seed()
        self._live_seed_fp = (custody.seed_fingerprint(live)
                              if live is not None else None)
        if self.backup_status()["state"] == "legacy":
            custody.warn(
                "this install has no confirmed paper backup on record (it "
                "predates forced backup). Fund-moving routes stay open so "
                "running wallets are not blocked; the human should run "
                f"`sudo spellbook export --prefix {config_dir}` to confirm.")
        if self.seed and self.cfg.get("musebook_signing_mode") == "daemon":
            from nacl.signing import SigningKey
            self._identity_key = SigningKey(self.seed)
        else:
            self._identity_key = None
        # sign_dashboard_challenge rate cap: a sliding one-minute window.
        self._dashboard_sign_window = DashboardSignWindow(
            self.cfg.get("dashboard_sign_per_minute", 30))
        # EVM chain wiring (SPEC §10): {"chains": {chain: {"rpc_url": str,
        # "enabled": bool}}, "mainnet_submit_enabled": bool}. No chains
        # configured -> approved spends do not submit (honest note, no-op).
        self.evm_cfg = self.cfg.get("evm", {})
        # Chia wiring (SPEC §10 phase 1): {"sage_data_dir": str, "rpc_port": int,
        # "fee_mojos": int, "mainnet_submit_enabled": bool}. The daemon is the
        # sole talker to Sage RPC; `sage rpc start` must be running against
        # the same data dir (the installer/drill starts it).
        self.chia_cfg = self.cfg.get("chia", {})
        # Solana wiring (SPEC §10 Solana): {"network": "devnet" |
        # "mainnet-beta" (default "devnet"), "rpc_url": str (optional —
        # defaults to the network's public endpoint),
        # "mainnet_submit_enabled": bool (default false)}. Direct HTTPS
        # JSON-RPC to a public node — no relay to deploy; the endpoint sees
        # public addresses, balances, and already-signed transactions only.
        self.solana_cfg = self.cfg.get("solana", {})
        # DEX venue recommendations (SPEC §10 v2): the user's recommended
        # swap venues. spellbook.json may carry {"dex":
        # {"recommended_venues": ["matcha", "uniswap"]}} — default is
        # both. This list is ADVISORY, not a gate: a dex_swap naming
        # another venue is queued with a prominent warning, and the
        # human's per-transaction approval is what authorizes the venue.
        # Unknown names still fail the daemon at startup (fail closed on
        # typos, not on policy).
        dex_cfg = self.cfg.get("dex", {})
        if not isinstance(dex_cfg, dict):
            raise ValueError("dex must be an object")
        raw_venues = dex_cfg.get("recommended_venues",
                                 list(dex_mod.DEFAULT_RECOMMENDED_VENUES))
        if (not isinstance(raw_venues, list) or not raw_venues
                or any(not isinstance(v, str) for v in raw_venues)):
            raise ValueError(
                "dex.recommended_venues must be a non-empty list of venue "
                "names")
        try:
            self.dex_recommended_venues = [dex_mod.normalize_venue(v)
                                           for v in raw_venues]
        except dex_mod.DexError as e:
            raise ValueError(f"bad dex.recommended_venues: {e}")
        self._dex_recommended_set = frozenset(self.dex_recommended_venues)
        # Pinned DEX contracts (S-20/S-21): the in-code table in dex.py is
        # the only source of swap targets, spenders and LP contracts. The
        # operator may add or replace entries explicitly with
        # {"dex": {"pinned_contracts": {"<chain id>": {"<role>": "0x.."}}}};
        # every override is logged here and labeled in the queue.
        try:
            self.dex_pin_overrides = dex_mod.parse_pin_overrides(
                dex_cfg.get("pinned_contracts"))
        except dex_mod.DexError as e:
            raise ValueError(f"bad dex.pinned_contracts: {e}")
        for cid, roles in sorted(self.dex_pin_overrides.items()):
            for role, addr in sorted(roles.items()):
                builtin = dex_mod.PINNED_CONTRACTS.get(cid, {}).get(role)
                note = (f" (replaces built-in {builtin})"
                        if builtin and builtin != addr else "")
                print(f"spellbookd: OPERATOR OVERRIDE: dex pinned {role} on "
                      f"chain {cid} = {addr}{note}", file=sys.stderr)
        # The Sage RPC child process, if we started one. The daemon owns the
        # whole Chia execution path (O10): it spawns `sage rpc start` against
        # the configured data home and talks to it over local mTLS. If Sage
        # is down, Chia spends fail closed in _execute_chia_spend.
        self._sage_proc = None
        # Binding to the Sage we start: the child's pid, and whether the
        # port was already answering before we started anything. Trust is
        # decided by the certificate pin (chia.sage_cert_fingerprint /
        # wallet.crt) on every connection; these are belt-and-braces.
        self._sage_started_pid = None
        self._sage_listener_preexisting = False

    # ------------------------------------------------------------ state
    def _load_queue(self):
        if os.path.exists(self.queue_path):
            with open(self.queue_path) as f:
                data = json.load(f)
            self.queue = data.get("items", {})
            self.next_qid = data.get("next_qid", 1)
        else:
            self.queue = {}
            self.next_qid = 1

    def _save_queue(self):
        _atomic_write_json(self.queue_path,
                           {"next_qid": self.next_qid, "items": self.queue})

    def _load_velocity(self):
        """Rebuild the 24h spend window from the sidecar (SPEC §10 step 11).

        The decision ledger itself carries only digests (P6), so executed/
        approved amounts live in this daemon-local sidecar — never in the API.
        """
        self.velocity = []  # [(ts, chain, asset, amount)]
        if os.path.exists(self.velocity_path):
            with open(self.velocity_path) as f:
                for line in f:
                    line = line.strip()
                    if line:
                        r = json.loads(line)
                        self.velocity.append((r["ts"], r["chain"], r["asset"], r["amount"]))
        self._prune_velocity()

    def _prune_velocity(self):
        cutoff = time.time() - VELOCITY_WINDOW_S
        kept = [row for row in self.velocity if row[0] >= cutoff]
        if len(kept) != len(self.velocity):
            self.velocity = kept
            with open(self.velocity_path, "w") as f:
                for ts, chain, asset, amount in kept:
                    f.write(json.dumps({"ts": ts, "chain": chain, "asset": asset,
                                        "amount": amount}, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())

    def _record_velocity(self, chain: str, asset: str, amount: int):
        self.velocity.append((time.time(), chain, asset, amount))
        with open(self.velocity_path, "a") as f:
            f.write(json.dumps({"ts": time.time(), "chain": chain, "asset": asset,
                                "amount": amount}, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def spent_last_24h(self, chain: str, asset: str) -> int:
        cutoff = time.time() - VELOCITY_WINDOW_S
        key = policy_key(chain, asset)
        return sum(a for ts, c, at, a in self.velocity
                   if ts >= cutoff and policy_key(c, at) == key)

    # ------------------------------------------------------------ auth
    def _auth(self, presented_hex: str):
        try:
            presented = bytes.fromhex(presented_hex)
        except ValueError:
            return None
        if token_auth.check(presented, self.request_token):
            return "request"
        if token_auth.check(presented, self.approve_token):
            return "approve"
        return None

    # ------------------------------------------------------------ routes
    def handle(self, req: dict, peer_uid: int) -> dict:
        role = self._auth(req.get("token", ""))
        if role is None:
            return {"ok": False, "error": "bad token"}
        # Peer-UID enforcement (S2, f-04): the kernel's peer credential is
        # ENFORCED — a stolen token presented from the wrong OS user is
        # denied and the attempt is ledgered. This is default-on: an
        # unconfigured allowlist fails closed instead of silently disabling
        # enforcement. Set allowed_request_uids / allowed_approve_uids in
        # spellbook.json (see docs/HUMAN_GUIDE.md §8).
        allowed_key = ("allowed_request_uids" if role == "request"
                       else "allowed_approve_uids")
        allowed = self.cfg.get(allowed_key)
        if allowed is None:
            self.ledger.append(req.get("muse_id", "?"),
                               _redacted(req).encode(),
                               None, "denied:uid-allowlist-unconfigured")
            return {"ok": False,
                    "error": f"peer UID allowlist not configured: set "
                             f"{allowed_key!r} in spellbook.json to the OS "
                             f"UIDs permitted this role"}
        if peer_uid not in allowed:
            self.ledger.append(req.get("muse_id", "?"),
                               _redacted(req).encode(),
                               None, "denied:uid-not-allowed")
            return {"ok": False, "error": "peer UID not allowed for this role"}
        route = req.get("route")
        params = req.get("params", {}) or {}

        if route in APPROVE_ROUTES and role != "approve":
            # S7: an approval the requester can grant is not an approval.
            self.ledger.append(req.get("muse_id", "?"), _redacted(req).encode(),
                               None, "denied:privilege-escalation-attempt")
            return {"ok": False, "error": "approve token required"}
        if route not in REQUEST_ROUTES and route not in APPROVE_ROUTES:
            return {"ok": False, "error": f"unknown route {route!r}"}
        if route not in BACKUP_PENDING_ROUTES:
            st = self.backup_status()
            if st["state"] == "pending":
                # S-16: no fund-moving route until the human has proven
                # the backup. The state lives in daemon-owned backup.json,
                # which no route (and so no token) can write.
                self.ledger.append(req.get("muse_id", "?"),
                                   _redacted(req).encode(),
                                   None, "denied:backup-pending")
                from spellbook import custody
                return {"ok": False, "backup_pending": True,
                        "error": custody.pending_message(self.config_dir)}

        handler = getattr(self, "rt_" + route, None)
        if handler is None:
            return {"ok": False, "error": "not implemented"}
        try:
            return handler(params, req.get("muse_id", "?"))
        except (evm.EvmError, chia.SageError, chia_relay.RelayError,
                solana_mod.SolanaError, dex_mod.DexError,
                chia_offer.OfferError, chia_sign.ChiaSignError) as e:
            # A request handler must never let a validation/broadcast
            # error escape as a dropped connection: return a structured
            # failure instead (e.g. an invalid fee_mojos raised from
            # _fee_of outside a handler-local try/except, or an offer
            # string that parses but decodes to no settlement output).
            return {"ok": False, "error": str(e)}
        except RecursionError:
            # Untrusted CLVM / JSON shapes must never take the process
            # down; the parsers are iterative, this is the backstop.
            return {"ok": False, "error": "request too deeply nested"}

    def backup_status(self) -> dict:
        """Forced-backup state (review S-16): confirmed | pending | legacy."""
        from spellbook import custody
        config_dir = getattr(self, "config_dir", None)
        if config_dir is None:  # a bare test double with no config dir
            return {"state": "legacy"}
        return custody.backup_status(config_dir,
                                     getattr(self, "_live_seed_fp", None))

    # ------------------------------------------------------------ chain execution
    def _signing_seed(self):
        """The seed that actually signs under the configured derivation.

        Standard mode signs with the BIP-39 seed only; KDF mode signs with
        the daemon seed only. A spend can never draw keys from the other
        wallet set, and a missing active seed fails closed even when the
        other set is present.
        """
        return self.std_seed if self.key_derivation == "standard" else self.seed

    def _evm_key(self, chain):
        """(priv_bytes, address) for an EVM chain under the configured derivation.

        KDF mode: the labeled secp256k1 scalar (existing behavior).
        Standard mode: BIP-32 m/44'/60'/0'/0/0 of the BIP-39 seed — the key
        MetaMask derives from the same mnemonic.
        """
        if self.key_derivation == "standard":
            from spellbook import stdkeys
            priv = stdkeys.evm_privkey(self.std_seed)
            return priv, stdkeys.evm_address(priv)
        d = kdf.derive_labeled(self.seed, chain, "default")
        return bytes.fromhex(d["scalar_hex"]), d["address"]

    def _load_std_seed_from_envelope(self) -> bytes:
        """Decrypt the passwordless ENC2 envelope and return the 64-byte seed.

        Review S-16: the decrypting key is the daemon's OWN ceremony key,
        <config_dir>/ceremony/private.pem (daemon user, 0600, 0700 dir),
        generated by `spellbook ceremony-key` as that user. The envelope may
        sit anywhere, including in agent reach. A legacy key the old
        ceremony left in the agent's workspace is moved into the daemon's
        dir when the daemon has one of its own (custody.load_envelope_seed);
        otherwise it is used with a loud warning so an existing install
        still starts. The decrypted seed is held in memory only, never
        logged and never returned by any route.

        Fails closed on any ownership, permissions, format, or decryption
        problem.
        """
        from spellbook import custody
        seed, info = custody.load_envelope_seed(self.config_dir, self.cfg)
        for w in info["warnings"]:
            custody.warn(w)
        self.custody_info = {k: info[k] for k in
                             ("key_source", "key_origin", "separation")}
        if info["key_source"] == "daemon" and info["key_origin"] == "generated":
            # A seed sealed to a daemon-generated key came from the new
            # ceremony: it stays backup-pending until the human proves the
            # words (an adopted legacy key keeps its install's state).
            custody.require_backup(self.config_dir)
        return seed

    def _chia_master_sk(self, chain):
        """32-byte Chia master secret for `chain` under the configured derivation.

        KDF mode: the per-chain labeled BLS scalar (existing behavior).
        Standard mode: the BLS key_gen master key of the BIP-39 seed — the
        same key Sage derives from the same mnemonic (one key; only the
        bech32m HRP differs between testnet11 and mainnet).
        """
        if self.key_derivation == "standard":
            from spellbook import stdkeys
            return stdkeys.chia_master_sk(self.std_seed)
        d = kdf.derive_labeled(self.seed, chain, "default")
        return bytes.fromhex(d["scalar_hex"])

    def _solana_keypair(self, chain):
        """solders Keypair for a Solana chain under the configured derivation.

        KDF mode: the custom labeled seed (32 bytes from the daemon seed via
        solana.custom_seed — same domain-separation family as §2, no
        modular reduction since ed25519 seeds are arbitrary bytes).
        Standard mode: SLIP-0010 m/44'/501'/0'/0' of the BIP-39 seed — the
        key Phantom/Solflare derives from the same mnemonic.
        Spends use the active signing seed only: in standard mode the 64-byte
        BIP-39 seed, in KDF mode the 32-byte daemon seed — never the other
        wallet set, and a missing active seed fails closed even when the
        other set is present (via _signing_seed).
        """
        seed = self._signing_seed()
        if seed is None:
            raise solana_mod.SolanaError("no seed configured — cannot sign")
        if self.key_derivation == "standard":
            return solana_mod.standard_keypair(seed)
        return solana_mod.custom_keypair(seed, chain, "default")

    def _active_solana_chain(self) -> str:
        """The chain id the configured Solana network maps to.

        solana.network defaults to "devnet"; "mainnet-beta" is the only
        other accepted value. Anything else is a config error and fails
        closed here rather than pointing at an unintended network.
        """
        net = self.solana_cfg.get("network", "devnet")
        if net == "devnet":
            return "solana-devnet"
        if net == "mainnet-beta":
            return "solana-mainnet"
        raise solana_mod.SolanaError(
            f"bad solana.network {net!r} — expected 'devnet' or 'mainnet-beta'")

    def _execute_solana_spend(self, params: dict) -> dict:
        """Build, sign, and broadcast an approved native SOL transfer (§10 Solana).

        Flow: network-mismatch check against the configured active network
        (fail closed), mainnet gate (§10.14-17), active-seed key derivation,
        genesis-hash check on the RPC (a mispointed RPC cannot redirect
        funds), fresh blockhash, local sign with pre-broadcast
        self-verification, sendTransaction, and confirmation tracking.

        Returns {"submitted": True, "tx_hash": <signature>, "slot": ...}.
        Raises solana_mod.SolanaError on any failure — a spend that never
        left the machine records nothing and consumes no velocity; a
        confirmation timeout raises BroadcastUnknown (fate unknown — the
        human reconciles the signature on-chain before any re-request).
        Spends use the "default" label's key (v1).
        """
        chain = params["chain"]
        if chain not in solana_mod.NETWORKS:
            raise solana_mod.SolanaError(f"unknown Solana chain {chain!r}")
        active = self._active_solana_chain()
        if chain != active:
            raise solana_mod.SolanaError(
                f"network mismatch: daemon is configured for {active}, "
                f"spend requested {chain} — refusing")
        info = solana_mod.NETWORKS[chain]
        if not info["testnet"] and not self.solana_cfg.get("mainnet_submit_enabled"):
            raise solana_mod.SolanaError(
                "mainnet submission refused for solana-mainnet — needs the "
                "separately-authorized mainnet_submit_enabled flag (§10.14-17)")
        if params.get("amount_wei") is not None or params.get("amount_mojos") is not None:
            raise solana_mod.SolanaError(
                "wei/mojos on a Solana chain — schema misuse, refusing")
        dest = params.get("destination", "")
        amount = params["amount_lamports"]
        kp = self._solana_keypair(chain)
        rpc = solana_mod.SolanaRpc(
            chain, url=self.solana_cfg.get("rpc_url") or info["url"])
        built = solana_mod.sign_transfer(kp, dest, amount, rpc)
        # The approved intent, re-checked against the built tx's decoded
        # fields. Explicit checks, not assert: fail-closed under -O too.
        if (built["from"] != solana_mod.address_of_keypair(kp)
                or built["to"] != dest
                or built["lamports"] != amount):
            raise solana_mod.SolanaError(
                "signed tx intent mismatch — approved intent violated, "
                "refusing to broadcast")
        prev, self._in_flight = self._in_flight, built["signature"]
        try:
            sig, st = solana_mod.send_and_wait(rpc, built)
        except solana_mod.BroadcastUnknown:
            raise
        except solana_mod.SolanaError:
            self._in_flight = prev  # proven not taken, or failed on-chain
            raise
        return {"submitted": True, "tx_hash": sig,
                "slot": st.get("slot"), "from": built["from"]}

    # Reference of the transaction handed over during the current execution
    # ("" when it has none yet), or None while nothing has left the machine.
    # Requests are served one at a time, so one slot is enough.
    _in_flight = None

    # Network fees committed during the current execution, and how much more
    # the chain's daily native cap allows (None = no cap to hold here).
    _fee_spent = 0
    _fee_room = None

    def _native_room(self, params: dict):
        """What the daily native cap leaves for network fees after this
        intent's own native legs. None when no such cap is set."""
        chain = params.get("chain")
        cap = self.policy.daily_velocity_cap.get((chain, "native")) \
            if chain in evm.CHAINS else None
        if cap is None:
            return None
        own = sum(a for _, asset, a in self._velocity_entries(params)
                  if asset == "native")
        return cap - self.spent_last_24h(chain, "native") - own

    def _execute_spend(self, params: dict) -> dict:
        """Run one approved intent; never call a sent payment a failure.

        Executors set `_in_flight` when value is handed over and clear it
        only on proof that it did not move. Any other error after that point
        becomes BroadcastUnknown, whatever raised it, so callers count the
        amount toward the caps and tell the human to reconcile.

        Network fees must fit the daily native cap too, whoever approved.
        """
        self._in_flight = None
        self._fee_spent = 0
        self._fee_room = self._native_room(params)
        try:
            return self._dispatch_spend(params)
        except (evm.BroadcastUnknown, chia.BroadcastUnknown,
                chia_relay.BroadcastUnknown, solana_mod.BroadcastUnknown):
            raise
        except Exception as e:
            if self._in_flight is None:
                raise
            raise chia.BroadcastUnknown(
                self._in_flight,
                f"error after the transaction was handed over: {e} — it may "
                "have landed; reconcile on-chain before re-requesting") from e
        finally:
            self._in_flight = None
            self._fee_room = None

    def _evm_check_fee(self, chain: str, signed: dict) -> int:
        """The most this signed tx can pay the network, or a refusal.

        Reads the signed fields, so no path can skip the limits. The price
        comes from the RPC and an explicit gas_limit from the requester;
        neither may spend more than the owner allows.
        """
        price, limit = signed["gas_price_wei"], signed["gas_limit"]
        entry = (self.evm_cfg.get("chains") or {}).get(chain)
        max_price, max_fee = evm.fee_limits(chain, entry)
        if price > max_price:
            raise evm.EvmError(
                f"gas price {price} wei is over the {chain} limit of "
                f"{max_price} wei (evm.chains.{chain}.max_gas_price_wei) — "
                "nothing was sent")
        fee = price * limit
        total = self._fee_spent + fee
        if total > max_fee:
            raise evm.EvmError(
                f"network fees of up to {total} wei are over the {chain} "
                f"limit of {max_fee} wei per intent (evm.chains.{chain}."
                "max_network_fee_wei) — this transaction was not sent")
        if self._fee_room is not None and total > self._fee_room:
            raise evm.EvmError(
                f"network fees of up to {total} wei would breach the daily "
                f"native cap on {chain} — this transaction was not sent")
        return fee

    def _evm_broadcast(self, rpc, signed: dict) -> tuple:
        """evm.send_and_wait, within the fee limits, with the in-flight
        record kept in step. The fee counts toward the native cap unless the
        tx was provably never taken: a reverted tx still pays it. It counts
        at its signed maximum; the RPC's own figure is not trusted."""
        chain = f"evm-{signed['chain_id']}"
        fee = self._evm_check_fee(chain, signed)
        prev, self._in_flight = self._in_flight, signed["tx_hash"]
        taken = True
        try:
            return evm.send_and_wait(rpc, signed)
        except (evm.BroadcastUnknown, evm.TxReverted) as e:
            if isinstance(e, evm.TxReverted):
                self._in_flight = prev  # no value moved
            raise
        except evm.EvmError:
            self._in_flight = prev
            taken = False  # proven never taken
            raise
        finally:
            if taken and fee:
                self._fee_spent += fee
                self._record_velocity(chain, "native", fee)

    def _dispatch_spend(self, params: dict) -> dict:
        """Build, sign, and broadcast an approved transfer (SPEC §10).

        Returns {"submitted": True, "tx_hash": ..., "block": ...} on success,
        {"submitted": False, "note": ...} when no chain is configured, and
        raises evm.EvmError on any failure — a spend that never left the
        machine records nothing and consumes no velocity. Spends use the
        "default" label's key (v1).
        """
        chain = params["chain"]
        # Single dispatch point for off-chain message signing (SPEC §10):
        # Chia signs via Sage RPC; EVM and Solana sign locally with the
        # daemon's own keys. message_sign never reaches a spend path.
        if params.get("intent") == "message_sign":
            return self._execute_message_sign(params)
        if chain in chia.NETWORKS:
            return self._execute_chia_spend(params)
        if chain in solana_mod.NETWORKS:
            # Second layer for S-09 (queued items approved later included).
            try:
                _plain_transfer_asset(chain, params.get("asset", "native"))
            except ValueError as e:
                raise solana_mod.SolanaError(str(e)) from e
            return self._execute_solana_spend(params)
        if chain not in evm.CHAINS:
            return {"submitted": False,
                    "note": f"chain submission not configured for {chain}"}
        # DEX intents (SPEC §10 v2): bounded swap / LP-add. The queue held
        # bounds; execution fetches the firm quote now and refuses to sign
        # unless it fits inside the approved bounds.
        intent = params.get("intent")
        if intent == "dex_swap":
            return self._execute_evm_swap(params)
        if intent == "dex_lp_add":
            return self._execute_evm_lp_add(params)
        if intent == "dex_lp_remove":
            return self._execute_evm_lp_remove(params)
        if intent == "dex_lp_claim":
            return self._execute_evm_lp_claim(params)
        if intent == "contract_deploy":
            return self._execute_contract_deploy(params)
        if intent == "contract_call":
            return self._execute_contract_call(params)
        if intent is not None:
            raise evm.EvmError(f"intent {intent!r} has no EVM execution path")
        # A plain transfer sends native wei and never reads `asset`, so
        # the approved label must be the native coin (S-09; also covers
        # items queued before the request-time check existed).
        try:
            _plain_transfer_asset(chain, params.get("asset", "native"))
        except ValueError as e:
            raise evm.EvmError(str(e)) from e
        entry = (self.evm_cfg.get("chains") or {}).get(chain) or {}
        if not entry.get("enabled") or not entry.get("rpc_url"):
            return {"submitted": False,
                    "note": f"chain submission not configured for {chain}"}
        info = evm.CHAINS[chain]
        if not info["testnet"] and not self.evm_cfg.get("mainnet_submit_enabled"):
            raise evm.EvmError(
                f"mainnet submission refused for {chain} — needs the "
                "separately-authorized mainnet_submit_enabled flag (§10.14-17)")
        if self._signing_seed() is None:
            raise evm.EvmError("no seed configured — cannot sign")
        if params.get("amount_mojos") is not None or params.get("amount_lamports") is not None:
            raise evm.EvmError("mojos/lamports on an EVM chain — schema misuse, refusing")
        dest = params.get("destination", "")
        if not evm.is_address(dest):
            raise evm.EvmError(f"bad destination address: {dest!r}")
        amount = params["amount_wei"]
        priv, sender = self._evm_key(chain)
        rpc = evm.Rpc(entry["rpc_url"])
        if rpc.chain_id() != info["chain_id"]:
            raise evm.EvmError(
                f"RPC reports a different chain id than {chain} — aborting")
        # Gas limit comes from the node, never hardcoded: on Robinhood Chain
        # (Arbitrum-style) the intrinsic cost of a transfer exceeds 21000,
        # so a hardcoded limit dies with "intrinsic gas too low". estimate
        # fails closed — no guess is ever broadcast.
        gas_limit = max(rpc.estimate_gas(sender, dest, amount),
                        evm.TRANSFER_GAS_LIMIT)
        signed = evm.sign_legacy_transfer(priv, info["chain_id"],
                                          rpc.nonce(sender), dest, amount,
                                          _evm_gas_price(rpc), gas_limit)
        # The approved intent, re-checked against the signed tx's fields.
        # Explicit checks, not assert: this module must stay fail-closed
        # even under `python -O` (which strips assert statements).
        for name, got, want in (
                ("from", signed["from"].lower(), sender.lower()),
                ("to", signed["to"].lower(), dest.lower()),
                ("value_wei", signed["value_wei"], amount),
                ("chain_id", signed["chain_id"], info["chain_id"])):
            if got != want:
                raise evm.EvmError(
                    f"signed tx {name} mismatch ({got!r} != {want!r}) — "
                    "approved intent violated, refusing to broadcast")
        tx_hash, _, block = self._evm_broadcast(rpc, signed)
        return {"submitted": True, "tx_hash": tx_hash,
                "block": block, "from": sender}

    # ------------------------------------------------------------ DEX execution
    def _evm_dex_guards(self, params: dict):
        """Chain-config gates shared by swap and LP execution. Returns
        (info, rpc, priv, sender). Raises evm.EvmError fail-closed."""
        chain = params["chain"]
        entry = (self.evm_cfg.get("chains") or {}).get(chain) or {}
        if not entry.get("enabled") or not entry.get("rpc_url"):
            raise evm.EvmError(f"chain submission not configured for {chain}")
        info = evm.CHAINS[chain]
        if not info["testnet"] and not self.evm_cfg.get("mainnet_submit_enabled"):
            raise evm.EvmError(
                f"mainnet submission refused for {chain} — needs the "
                "separately-authorized mainnet_submit_enabled flag (§10.14-17)")
        if self._signing_seed() is None:
            raise evm.EvmError("no seed configured — cannot sign")
        rpc = evm.Rpc(entry["rpc_url"])
        if rpc.chain_id() != info["chain_id"]:
            raise evm.EvmError(
                f"RPC reports a different chain id than {chain} — aborting")
        priv, sender = self._evm_key(chain)
        return info, rpc, priv, sender

    def _evm_send_call(self, rpc, priv: bytes, chain_id: int, sender: str,
                       nonce: int, to: str, value_wei: int, data_hex: str,
                       gas_price_wei: int, what: str,
                       gas_limit: int | None = None) -> tuple:
        """Estimate, sign, verify, broadcast one contract call; wait for the
        receipt and require success. Returns (tx_hash, next_nonce, block).

        gas_limit: when None the node estimates (fail-closed — the DEX
        default, and the recommended path); an explicit limit is used
        verbatim. The signed tx's fields are re-checked against the plan
        (explicit checks, not assert — fail-closed under python -O). A
        revert or a missing receipt raises; a broadcast with no receipt in
        time raises BroadcastUnknown (never a plain failure — no blind
        retries).
        """
        if gas_limit is None:
            gas_limit = rpc.estimate_gas_call(sender, to, value_wei, data_hex)
        signed = evm.sign_legacy_call(priv, chain_id, nonce, to, value_wei,
                                      data_hex, gas_price_wei, gas_limit)
        for name, got, want in (
                ("from", signed["from"].lower(), sender.lower()),
                ("to", signed["to"].lower(), to.lower()),
                ("data", signed["data"].lower(), data_hex.lower()),
                ("value_wei", signed["value_wei"], value_wei),
                ("chain_id", signed["chain_id"], chain_id)):
            if got != want:
                raise evm.EvmError(
                    f"{what}: signed tx {name} mismatch — approved intent "
                    "violated, refusing to broadcast")
        try:
            tx_hash, _, block = self._evm_broadcast(rpc, signed)
        except evm.TxReverted as e:
            raise evm.TxReverted(f"{what} {e}") from e
        return tx_hash, nonce + 1, block

    def _evm_ensure_allowance(self, rpc, priv: bytes, chain_id: int,
                              sender: str, nonce: int, token: str,
                              spender: str, amount_wei: int,
                              gas_price_wei: int) -> tuple:
        """Exact-amount ERC-20 approval if on-chain allowance is short.

        Approves the EXACT amount the trade needs — never unlimited.
        Returns (approve_tx_hash | None, next_nonce).
        """
        raw = rpc.eth_call(token,
                           dex_mod.build_allowance_calldata(sender, spender),
                           sender)
        if dex_mod.decode_allowance(raw) >= amount_wei:
            return None, nonce
        data = dex_mod.build_approve_calldata(spender, amount_wei)
        prev = self._in_flight
        tx_hash, next_nonce, _block = self._evm_send_call(
            rpc, priv, chain_id, sender, nonce, token, 0, data,
            gas_price_wei, "approve")
        self._in_flight = prev  # confirmed, and an approval moves no value
        return tx_hash, next_nonce

    def _execute_evm_swap(self, params: dict) -> dict:
        """Execute an approved dex_swap intent.

        One approval = one execution attempt: the approve (exact amount,
        only if allowance is short) and the swap are the single execution
        of this intent. The firm quote is fetched NOW and validated
        against the approved bounds before anything is signed.
        """
        import os
        info, rpc, priv, sender = self._evm_dex_guards(params)
        dl = params.get("deadline_sec")
        if dl is not None and time.time() > dl:
            raise evm.EvmError("swap intent expired — refusing")
        # Venue checks at execution time. The recommended-venue list is
        # advisory (the human's approval already authorized this swap),
        # so only hard facts are re-checked here: the venue name must be
        # known and it must serve the chain. A venue that cannot route
        # the chain is refused — executing would be a guaranteed failure.
        try:
            venue = dex_mod.normalize_venue(params["venue"])
        except dex_mod.DexError as e:
            raise evm.EvmError(f"schema violation: {e}")
        if not dex_mod.venue_serves_chain(venue, info["chain_id"]):
            raise evm.EvmError(
                f"venue {venue!r} does not serve chain id "
                f"{info['chain_id']} — refusing")
        env_key = dex_mod.VENUE_ENV_KEYS[venue]
        api_key = os.environ.get(env_key) or ""
        # matcha and cast need no key of the agent's own (keys are held
        # server-side); only Uniswap does.
        if not api_key and venue not in dex_mod.VENUES_KEY_OPTIONAL:
            raise evm.EvmError(
                f"{env_key} not in the daemon environment — cannot fetch "
                "a firm quote, refusing")
        # S-20: the venue's transaction may only go to the contract pinned
        # for this venue and chain. Refuse before asking for a quote.
        pins = getattr(self, "dex_pin_overrides", None) or {}
        try:
            dex_mod.pinned_contract(info["chain_id"],
                                    dex_mod.VENUE_SWAP_TARGET[venue], pins)
        except dex_mod.DexError as e:
            raise evm.EvmError(f"venue {venue!r}: {e}")
        sell, buy = params["sell_token"], params["buy_token"]
        amount = params["sell_amount_wei"]
        # Firm quote, fetched at execution time (quotes live ~30s).
        if venue == dex_mod.VENUE_MATCHA:
            quote = dex_mod.ZeroExClient(api_key).quote(
                info["chain_id"], sell, buy, amount, sender,
                slippage_bps=params["max_slippage_bps"])
        elif venue == dex_mod.VENUE_CAST:
            quote = dex_mod.CastClient(api_key).quote(
                info["chain_id"], sell, buy, amount, sender,
                slippage_bps=params["max_slippage_bps"])
        else:
            uni = dex_mod.UniswapClient(api_key)
            zero = "0x0000000000000000000000000000000000000000"
            sell_q = zero if sell == dex_mod.NATIVE_SENTINEL else sell
            buy_q = zero if buy == dex_mod.NATIVE_SENTINEL else buy
            # The Permit2 allowance comes as a transaction, never a permit
            # to sign: the daemon issues its own exact-amount
            # Permit2.approve to the pinned router below.
            q = uni.quote(info["chain_id"], sell_q, buy_q, amount, sender,
                          slippage_pct=params["max_slippage_bps"] / 100,
                          permit_as_transaction=True)
            quote = uni.swap(q["raw"], info["chain_id"], sell_q, buy_q,
                             amount, sender,
                             slippage_pct=params["max_slippage_bps"] / 100)
            # Normalize back to the intent's token representation for the
            # bounds check below.
            quote["sell_token"], quote["buy_token"] = sell, buy
        # The quote fetch retries transient network drops for up to
        # dex.RETRY_BUDGET_SEC, so the approval window may have closed
        # while it waited.
        if dl is not None and time.time() > dl:
            raise evm.EvmError(
                "swap intent expired while fetching the quote — refusing")
        # S-20: the venue's transaction is decoded and bound to the intent
        # (pinned target and spender, selector, sell token/amount,
        # recipient = this wallet, minimum out) — not the quote's claims.
        plan = dex_mod.validate_swap_intent_against_quote(
            {"chain_id": info["chain_id"], "venue": venue, "wallet": sender,
             "sell_token": sell, "buy_token": buy, "sell_amount_wei": amount,
             "min_buy_amount_wei": params["min_buy_amount_wei"],
             "max_slippage_bps": params["max_slippage_bps"],
             "pin_overrides": pins},
            quote)
        if plan["decoded"]["target_role"] == dex_mod.PIN_ALLOWANCE_HOLDER:
            _require_genuine_settler(rpc, plan["decoded"].get("settler"))
        nonce = rpc.nonce(sender)
        gas_price = _evm_gas_price(rpc)
        approve_tx = permit2_tx = None
        if plan["needs_approval"]:
            # Exact amount, pinned spender, sell token — re-checked here
            # at the point of signing, never unlimited.
            dex_mod.check_swap_approval(
                chain_id=info["chain_id"], venue=venue, token=sell,
                spender=plan["allowance_target"],
                amount=plan["approve_amount_wei"], sell_token=sell,
                sell_amount=amount, pin_overrides=pins)
            approve_tx, nonce = self._evm_ensure_allowance(
                rpc, priv, info["chain_id"], sender, nonce, sell,
                plan["allowance_target"], plan["approve_amount_wei"],
                gas_price)
        if plan.get("permit2_spender"):
            # Universal Router token sell: Permit2 stage 2, exact amount,
            # to the pinned router the decoded tx targets, expiring with
            # the intent. allowance_target is the pinned Permit2.
            spender = dex_mod.check_permit2_approval(
                chain_id=info["chain_id"], token=sell,
                spender=plan["permit2_spender"],
                amount=plan["approve_amount_wei"], sell_token=sell,
                sell_amount=amount, pin_overrides=pins)
            if spender != plan["to"]:
                raise dex_mod.DexError(
                    f"Permit2 spender {spender} is not the swap target "
                    f"{plan['to']} — refusing")
            permit2_tx, nonce = self._evm_ensure_permit2_allowance(
                rpc, priv, info["chain_id"], sender, nonce, sell,
                plan["allowance_target"], spender,
                plan["approve_amount_wei"], dl or int(time.time()) + 600,
                gas_price)
        tx_hash, _, block = self._evm_send_call(
            rpc, priv, info["chain_id"], sender, nonce,
            plan["to"], plan["value_wei"], plan["data"], gas_price, "swap")
        out = {"submitted": True, "tx_hash": tx_hash, "block": block,
               "from": sender, "buy_amount_wei": plan["buy_amount_wei"],
               "decoded": plan["decoded"]}
        if approve_tx:
            out["approve_tx_hash"] = approve_tx
        if permit2_tx:
            out["permit2_approve_tx_hash"] = permit2_tx
        return out

    def _execute_evm_lp_add(self, params: dict) -> dict:
        """Execute an approved dex_lp_add intent.

        Calldata is built locally from the approved bounds via the
        whitelisted dex builders — the daemon never signs opaque
        caller-supplied calldata. Both tokens get exact-amount approvals
        (only where allowance is short), then the LP call.
        """
        info, rpc, priv, sender = self._evm_dex_guards(params)
        dl = params.get("deadline_sec")
        if dl is not None and time.time() > dl:
            raise evm.EvmError("LP intent expired — refusing")
        call_deadline = dl or int(time.time()) + 600
        if call_deadline <= time.time() + 60:
            raise evm.EvmError(
                "LP deadline too close — calldata would revert on-chain")
        protocol = params["protocol"]
        if protocol == "v4":
            return self._execute_evm_lp_add_v4(
                params, info, rpc, priv, sender, call_deadline)
        # S-21: the router is re-resolved from the pin table at signing.
        router = self._lp_pin(params["chain"], protocol, params.get("router"),
                              "router")
        tok_a, tok_b = params["token_a"], params["token_b"]
        amt_a, amt_b = params["amount_a_wei"], params["amount_b_wei"]
        try:
            if protocol == "v2":
                data = dex_mod.build_v2_add_liquidity_calldata(
                    tok_a, tok_b, amt_a, amt_b,
                    params["amount_a_min_wei"], params["amount_b_min_wei"],
                    sender, call_deadline)
                # Decode what is about to be signed and bind it: the
                # approved pair, each leg within its cap, LP to the wallet.
                decoded = dex_mod.decode_v2_add_liquidity_calldata(
                    data, token_a=tok_a, token_b=tok_b, amount_a_cap=amt_a,
                    amount_b_cap=amt_b,
                    amount_a_min=params["amount_a_min_wei"],
                    amount_b_min=params["amount_b_min_wei"], wallet=sender)
            else:
                t0, t1 = (tok_a, tok_b) if tok_a.lower() < tok_b.lower() \
                    else (tok_b, tok_a)
                a0, a1 = (amt_a, amt_b) if tok_a.lower() < tok_b.lower() \
                    else (amt_b, amt_a)
                m0, m1 = (params["amount_a_min_wei"],
                          params["amount_b_min_wei"]) \
                    if tok_a.lower() < tok_b.lower() \
                    else (params["amount_b_min_wei"],
                          params["amount_a_min_wei"])
                data = dex_mod.build_v3_mint_calldata(
                    t0, t1, params["fee"], params["tick_lower"],
                    params["tick_upper"], a0, a1, m0, m1, sender,
                    call_deadline)
                decoded = dex_mod.decode_v3_mint_calldata(
                    data, token0=t0, token1=t1, amount0_cap=a0,
                    amount1_cap=a1, amount0_min=m0, amount1_min=m1,
                    fee=params["fee"], tick_lower=params["tick_lower"],
                    tick_upper=params["tick_upper"], wallet=sender)
        except dex_mod.DexError as e:
            raise evm.EvmError(str(e))
        decoded["target"] = router
        nonce = rpc.nonce(sender)
        gas_price = _evm_gas_price(rpc)
        approve_txs = []
        for tok, amt in ((tok_a, amt_a), (tok_b, amt_b)):
            ah, nonce = self._evm_ensure_allowance(
                rpc, priv, info["chain_id"], sender, nonce, tok,
                router, amt, gas_price)
            if ah:
                approve_txs.append(ah)
        tx_hash, _, block = self._evm_send_call(
            rpc, priv, info["chain_id"], sender, nonce,
            router, 0, data, gas_price, "lp_add")
        out = {"submitted": True, "tx_hash": tx_hash, "block": block,
               "from": sender, "decoded": decoded}
        if approve_txs:
            out["approve_tx_hashes"] = approve_txs
        return out

    def _execute_evm_lp_add_v4(self, params: dict, info, rpc, priv: bytes,
                               sender: str, call_deadline: int) -> dict:
        """Execute an approved v4 dex_lp_add intent.

        Two-stage Permit2 approvals (token -> Permit2, then Permit2 ->
        PositionManager), both exact-amount and only where short — the
        native side skips approvals and settles via msg.value instead.
        Then modifyLiquidities([MINT_POSITION, SETTLE_PAIR]). Pre-flight
        reads prove the address is a PositionManager and the pool is
        initialized — read-only, fail closed.
        """
        # S-21: PositionManager and Permit2 come from the pin table at
        # signing; the queued values must still match it.
        posm = self._lp_pin(params["chain"], "v4",
                            params.get("position_manager"), "position_manager")
        permit2 = self._lp_pin(params["chain"], "permit2",
                               params.get("permit2"), "permit2")
        c0, c1 = params["token_a"], params["token_b"]  # sorted at validation
        native = c0.lower() == dex_mod.V4_NATIVE_CURRENCY
        pins = getattr(self, "dex_pin_overrides", None) or {}
        pool_manager = dex_mod.decode_address_return(rpc.eth_call(
            posm, dex_mod.build_posm_pool_manager_calldata(), sender))
        # The built-in PoolManager pin belongs with the built-in
        # PositionManager; an operator-replaced PositionManager is checked
        # only against an operator-pinned PoolManager.
        over = pins.get(info["chain_id"], {})
        pinned_pm = dex_mod.pinned_contracts(info["chain_id"], pins).get(
            dex_mod.PIN_V4_POOL_MANAGER) \
            if (dex_mod.PIN_V4_POOL_MANAGER in over
                or dex_mod.PIN_V4_POSITION_MANAGER not in over) else None
        if pinned_pm and pool_manager.lower() != pinned_pm:
            raise evm.EvmError(
                f"PositionManager reports PoolManager {pool_manager}, not the "
                f"pinned {pinned_pm} — refusing")
        pool_id = dex_mod.v4_pool_id(c0, c1, params["fee"],
                                     params["tick_spacing"], params["hooks"],
                                     allow_native=native)
        try:
            sqrt_price = dex_mod.decode_slot0_sqrt_price_x96(rpc.eth_call(
                pool_manager,
                dex_mod.build_pool_manager_get_slot0_calldata(pool_id),
                sender))
        except evm.EvmError:
            # Robinhood Chain's modified PoolManager reverts on getSlot0 —
            # fall back to the read-only StateView lens for this chain.
            sv = dex_mod.pinned_contracts(info["chain_id"], pins).get(
                dex_mod.PIN_V4_STATE_VIEW) or \
                dex_mod.V4_STATE_VIEW_ADDRESSES.get(info["chain_id"])
            if not sv:
                raise
            sqrt_price = dex_mod.decode_slot0_sqrt_price_x96(rpc.eth_call(
                sv, dex_mod.build_state_view_get_slot0_calldata(pool_id),
                sender))
        if sqrt_price == 0:
            raise evm.EvmError("v4 pool is not initialized — mint would "
                               "revert on-chain, refusing")
        data = dex_mod.build_v4_lp_add_calldata(
            c0, c1, params["fee"], params["tick_spacing"], params["hooks"],
            params["tick_lower"], params["tick_upper"], params["liquidity"],
            params["amount_a_wei"], params["amount_b_wei"], sender,
            call_deadline, allow_native=native)
        nonce = rpc.nonce(sender)
        gas_price = _evm_gas_price(rpc)
        approve_txs = []
        for tok, max_amt in ((c0, params["amount_a_wei"]),
                             (c1, params["amount_b_wei"])):
            if tok.lower() == dex_mod.V4_NATIVE_CURRENCY:
                # Native settles from msg.value on the mint tx — no
                # Permit2 stages exist for it.
                continue
            ah, nonce = self._evm_ensure_allowance(
                rpc, priv, info["chain_id"], sender, nonce, tok, permit2,
                max_amt, gas_price)
            if ah:
                approve_txs.append(ah)
            ph, nonce = self._evm_ensure_permit2_allowance(
                rpc, priv, info["chain_id"], sender, nonce, tok, permit2,
                posm, max_amt, call_deadline, gas_price)
            if ph:
                approve_txs.append(ph)
        # The native max doubles as the tx value. Keep it tight for native
        # legs: any unspent native stays in the PositionManager.
        value_wei = params["amount_a_wei"] if native else 0
        # S-21: decode what is about to be signed and bind it — both legs
        # within their approved caps (native as tx value), the pool's
        # currencies, and the position NFT to this wallet.
        try:
            decoded = dex_mod.decode_v4_lp_add_calldata(
                data, value_wei=value_wei, currency0=c0, currency1=c1,
                amount0_cap=params["amount_a_wei"],
                amount1_cap=params["amount_b_wei"], wallet=sender)
        except dex_mod.DexError as e:
            raise evm.EvmError(str(e))
        decoded.update({"target": posm, "permit2": permit2})
        tx_hash, _, block = self._evm_send_call(
            rpc, priv, info["chain_id"], sender, nonce, posm, value_wei,
            data, gas_price, "lp_add_v4")
        out = {"submitted": True, "tx_hash": tx_hash, "block": block,
               "from": sender, "pool_manager": pool_manager,
               "pool_id": pool_id, "decoded": decoded}
        if approve_txs:
            out["approve_tx_hashes"] = approve_txs
        return out

    def _evm_ensure_permit2_allowance(self, rpc, priv: bytes, chain_id: int,
                                      sender: str, nonce: int, token: str,
                                      permit2: str, spender: str,
                                      amount_wei: int, expiration: int,
                                      gas_price_wei: int) -> tuple:
        """Permit2 stage-2 approval, exact amount, expiry = intent deadline.

        Skips when the on-chain (amount, expiration) already covers the
        spend. Permit2.approve replaces the allowance — never unlimited.
        Returns (approve_tx_hash | None, next_nonce).
        """
        raw = rpc.eth_call(
            permit2,
            dex_mod.build_permit2_allowance_calldata(sender, token, spender),
            sender)
        amt, exp, _pnonce = dex_mod.decode_permit2_allowance(raw)
        if amt >= amount_wei and exp >= expiration:
            return None, nonce
        data = dex_mod.build_permit2_approve_calldata(
            token, spender, amount_wei, expiration)
        prev = self._in_flight
        tx_hash, next_nonce, _block = self._evm_send_call(
            rpc, priv, chain_id, sender, nonce, permit2, 0, data,
            gas_price_wei, "permit2_approve")
        self._in_flight = prev  # confirmed, and an approval moves no value
        return tx_hash, next_nonce

    def _evm_assert_position_owner(self, rpc, nft_contract: str,
                                   token_id: int, sender: str) -> None:
        """Fail closed unless this wallet owns the v3/v4 position NFT."""
        owner = dex_mod.decode_erc721_owner_of(rpc.eth_call(
            nft_contract, dex_mod.build_erc721_owner_of_calldata(token_id),
            sender))
        if owner.lower() != sender.lower():
            raise evm.EvmError(
                f"position NFT {token_id} is not owned by this wallet — "
                "refusing")

    def _execute_evm_lp_remove(self, params: dict) -> dict:
        """Execute an approved dex_lp_remove intent.

        v2: verify the pair contract's token0/token1 match, approve the
        exact LP-token burn amount to the router, then removeLiquidity.
        v3: assert NFT ownership, then multicall(decrease, collect).
        v4: assert NFT ownership, then
        modifyLiquidities([DECREASE, TAKE] [+ BURN on full exits]).
        """
        info, rpc, priv, sender = self._evm_dex_guards(params)
        dl = params.get("deadline_sec")
        if dl is not None and time.time() > dl:
            raise evm.EvmError("LP intent expired — refusing")
        call_deadline = dl or int(time.time()) + 600
        if call_deadline <= time.time() + 60:
            raise evm.EvmError(
                "LP deadline too close — calldata would revert on-chain")
        protocol = params["protocol"]
        tok_a, tok_b = params["token_a"], params["token_b"]
        nonce = rpc.nonce(sender)
        gas_price = _evm_gas_price(rpc)
        approve_txs = []
        if protocol == "v2":
            pair = params["pair"]
            pt0 = dex_mod.decode_address_return(rpc.eth_call(
                pair, dex_mod.build_v2_pair_token0_calldata(), sender))
            pt1 = dex_mod.decode_address_return(rpc.eth_call(
                pair, dex_mod.build_v2_pair_token1_calldata(), sender))
            s0, s1 = sorted([tok_a.lower(), tok_b.lower()])
            if pt0.lower() != s0 or pt1.lower() != s1:
                raise evm.EvmError(
                    "pair token0/token1 do not match token_a/token_b — "
                    "refusing to approve a stranger token")
            data = dex_mod.build_v2_remove_liquidity_calldata(
                tok_a, tok_b, params["liquidity"],
                params["amount_a_min_wei"], params["amount_b_min_wei"],
                sender, call_deadline)
            router = self._lp_pin(params["chain"], "v2",
                                  params.get("router"), "router")
            decoded = self._lp_decode(
                dex_mod.decode_v2_remove_liquidity_calldata, data,
                token_a=tok_a, token_b=tok_b, liquidity=params["liquidity"],
                amount_a_min=params["amount_a_min_wei"],
                amount_b_min=params["amount_b_min_wei"], wallet=sender)
            ah, nonce = self._evm_ensure_allowance(
                rpc, priv, info["chain_id"], sender, nonce, pair,
                router, params["liquidity"], gas_price)
            if ah:
                approve_txs.append(ah)
            to, what = router, "lp_remove_v2"
        elif protocol == "v3":
            npm = self._lp_pin(params["chain"], "v3", params.get("router"),
                               "router")
            self._evm_assert_position_owner(rpc, npm,
                                            params["token_id"], sender)
            data = dex_mod.build_v3_remove_and_collect_calldata(
                params["token_id"], params["liquidity"],
                params["amount_a_min_wei"], params["amount_b_min_wei"],
                sender, call_deadline)
            decoded = self._lp_decode(
                dex_mod.decode_v3_remove_calldata, data,
                token_id=params["token_id"], liquidity=params["liquidity"],
                amount0_min=params["amount_a_min_wei"],
                amount1_min=params["amount_b_min_wei"], wallet=sender)
            to, what = npm, "lp_remove_v3"
        else:  # v4
            posm = self._lp_pin(params["chain"], "v4",
                                params.get("position_manager"),
                                "position_manager")
            self._evm_assert_position_owner(rpc, posm,
                                            params["token_id"], sender)
            data = dex_mod.build_v4_lp_remove_calldata(
                params["token_id"], params["liquidity"],
                params["amount_a_min_wei"], params["amount_b_min_wei"],
                tok_a, tok_b, sender, call_deadline,
                burn_nft=params["burn_nft"],
                allow_native=tok_a.lower() == dex_mod.V4_NATIVE_CURRENCY)
            decoded = self._lp_decode(
                dex_mod.decode_v4_lp_take_calldata, data,
                token_id=params["token_id"], liquidity=params["liquidity"],
                amount0_min=params["amount_a_min_wei"],
                amount1_min=params["amount_b_min_wei"], currency0=tok_a,
                currency1=tok_b, wallet=sender, burn_nft=params["burn_nft"])
            to, what = posm, "lp_remove_v4"
        tx_hash, _, block = self._evm_send_call(
            rpc, priv, info["chain_id"], sender, nonce, to, 0, data,
            gas_price, what)
        decoded["target"] = to
        out = {"submitted": True, "tx_hash": tx_hash, "block": block,
               "from": sender, "decoded": decoded}
        if approve_txs:
            out["approve_tx_hashes"] = approve_txs
        return out

    @staticmethod
    def _lp_decode(decoder, data: str, **bounds) -> dict:
        """Decode the LP calldata about to be signed and bind it to the
        approved bounds (S-21); a mismatch refuses before signing."""
        try:
            return decoder(data, **bounds)
        except dex_mod.DexError as e:
            raise evm.EvmError(str(e))

    def _execute_evm_lp_claim(self, params: dict) -> dict:
        """Execute an approved dex_lp_claim intent.

        v3: assert NFT ownership, then collect (max uint128 = everything
        owed). v4: assert NFT ownership, then a zero-liquidity decrease
        (the documented fee-credit path) + take pair.
        """
        info, rpc, priv, sender = self._evm_dex_guards(params)
        dl = params.get("deadline_sec")
        if dl is not None and time.time() > dl:
            raise evm.EvmError("LP intent expired — refusing")
        protocol = params["protocol"]
        nonce = rpc.nonce(sender)
        gas_price = _evm_gas_price(rpc)
        if protocol == "v3":
            npm = self._lp_pin(params["chain"], "v3", params.get("router"),
                               "router")
            self._evm_assert_position_owner(rpc, npm,
                                            params["token_id"], sender)
            data = dex_mod.build_v3_collect_calldata(params["token_id"],
                                                     sender)
            decoded = self._lp_decode(
                dex_mod.decode_v3_collect_calldata, data,
                token_id=params["token_id"], wallet=sender)
            to, what = npm, "lp_claim_v3"
        else:  # v4
            posm = self._lp_pin(params["chain"], "v4",
                                params.get("position_manager"),
                                "position_manager")
            self._evm_assert_position_owner(rpc, posm,
                                            params["token_id"], sender)
            call_deadline = dl or int(time.time()) + 600
            if call_deadline <= time.time() + 60:
                raise evm.EvmError(
                    "LP deadline too close — calldata would revert on-chain")
            data = dex_mod.build_v4_lp_claim_calldata(
                params["token_id"], params["token_a"], params["token_b"],
                sender, call_deadline,
                allow_native=params["token_a"].lower()
                == dex_mod.V4_NATIVE_CURRENCY)
            decoded = self._lp_decode(
                dex_mod.decode_v4_lp_take_calldata, data,
                token_id=params["token_id"], liquidity=0, amount0_min=0,
                amount1_min=0, currency0=params["token_a"],
                currency1=params["token_b"], wallet=sender)
            to, what = posm, "lp_claim_v4"
        tx_hash, _, block = self._evm_send_call(
            rpc, priv, info["chain_id"], sender, nonce, to, 0, data,
            gas_price, what)
        decoded["target"] = to
        return {"submitted": True, "tx_hash": tx_hash, "block": block,
                "from": sender, "decoded": decoded}

    # ------------------------------------------------------------ contract execution
    def _execute_contract_deploy(self, params: dict) -> dict:
        """Execute an approved contract_deploy intent (SPEC §10 v3).

        One approval = one execution attempt. Init code is rebuilt from
        the queued decoded fields (never trusted from the wire), the gas
        limit comes from the node unless the human approved an explicit
        one, and the receipt's contractAddress is cross-checked against
        the CREATE address derived from (sender, nonce) before reporting.
        Returns {submitted, tx_hash, block, contract_address, from}.
        """
        info, rpc, priv, sender = self._evm_dex_guards(params)
        try:
            data_hex = abi_mod.encode_constructor(
                params["bytecode"], params.get("constructor_abi"),
                params.get("constructor_args") or [])
        except abi_mod.AbiError as e:
            raise evm.EvmError(f"approved deploy no longer encodes: {e}")
        value_wei = params.get("value_wei", 0)
        gas_limit = params.get("gas_limit")
        if gas_limit is None:
            gas_limit = rpc.estimate_gas_deploy(sender, value_wei, data_hex)
        gas_price = _evm_gas_price(rpc)
        nonce = rpc.nonce(sender)
        signed = evm.sign_legacy_deploy(priv, info["chain_id"], nonce,
                                        value_wei, data_hex, gas_price,
                                        gas_limit)
        # The approved intent, re-checked against the signed tx's fields.
        # Explicit checks, not assert: fail-closed even under `python -O`.
        for name, got, want in (
                ("from", signed["from"].lower(), sender.lower()),
                ("to", signed["to"], None),
                ("data", signed["data"].lower(), data_hex.lower()),
                ("value_wei", signed["value_wei"], value_wei),
                ("chain_id", signed["chain_id"], info["chain_id"])):
            if got != want:
                raise evm.EvmError(
                    f"deploy: signed tx {name} mismatch ({got!r} != "
                    f"{want!r}) — approved intent violated, refusing to "
                    "broadcast")
        try:
            tx_hash, rcpt, block = self._evm_broadcast(rpc, signed)
        except evm.TxReverted as e:
            raise evm.TxReverted(f"deploy {e}") from e
        contract_address = rcpt.get("contractAddress")
        expected = evm.contract_address_from_deploy(sender, nonce)
        if not contract_address or contract_address.lower() != expected.lower():
            raise evm.EvmError(
                f"deploy receipt contractAddress {contract_address!r} does "
                f"not match the CREATE address {expected} — refusing to "
                "report an unverified address")
        return {"submitted": True, "tx_hash": tx_hash,
                "block": block,
                "contract_address": contract_address, "from": sender}

    def _execute_contract_call(self, params: dict) -> dict:
        """Execute an approved contract_call intent (SPEC §10 v3).

        One approval = one execution attempt. Calldata is rebuilt from
        the queued decoded fields; _evm_send_call re-checks the signed
        tx's to/data/value against them before broadcast. Returns
        {submitted, tx_hash, block, logs, from}.
        """
        info, rpc, priv, sender = self._evm_dex_guards(params)
        try:
            data_hex = abi_mod.encode_function_call(params["method_abi"],
                                                    params.get("args") or [])
        except abi_mod.AbiError as e:
            raise evm.EvmError(f"approved call no longer encodes: {e}")
        value_wei = params.get("value_wei", 0)
        gas_price = _evm_gas_price(rpc)
        nonce = rpc.nonce(sender)
        tx_hash, _, block = self._evm_send_call(
            rpc, priv, info["chain_id"], sender, nonce,
            params["contract"], value_wei, data_hex, gas_price,
            f"contract_call:{params.get('method', '?')}",
            gas_limit=params.get("gas_limit"))
        try:
            rcpt = rpc.receipt(tx_hash)
        except evm.EvmError:
            rcpt = None  # the call succeeded; only its logs are missing
        logs = rcpt.get("logs", []) if isinstance(rcpt, dict) else []
        return {"submitted": True, "tx_hash": tx_hash, "block": block,
                "logs": logs, "from": sender}

    def _sage_rpc_ready(self) -> bool:
        """True if something answers on the Sage RPC port (TCP only)."""
        port = int(self.chia_cfg.get("rpc_port", 9257))
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=2)
            s.close()
            return True
        except OSError:
            return False

    def _sage_client(self) -> "chia.SageRpc":
        """A pinned SageRpc for the configured data dir.

        Every Sage conversation goes through here so the server-cert pin
        (wallet.crt on disk, and chia.sage_cert_fingerprint when recorded)
        is enforced on every connection, status reads included.
        """
        data_home = self.chia_cfg.get("sage_data_home")
        if not data_home:
            raise chia.SageError(
                "no chia.sage_data_home configured — cannot reach Sage RPC")
        data_dir = os.path.join(data_home, "com.rigidnetwork.sage")
        if not os.path.isdir(data_dir):
            raise chia.SageError(
                f"Sage data dir {data_dir} missing — refusing")
        return chia.SageRpc(
            data_dir, port=int(self.chia_cfg.get("rpc_port", 9257)),
            cert_fingerprint=self.chia_cfg.get("sage_cert_fingerprint"))

    def _ensure_sage_rpc(self) -> None:
        """Start `sage rpc start` if nothing answers on the RPC port.

        Idempotent and crash-tolerant: if the port already answers (e.g. an
        orphaned Sage from a previous daemon run using the same data dir)
        it is used ONLY if its TLS certificate matches the pinned
        wallet.crt — a listener that answered before this daemon started a
        child is remembered as pre-existing and must pass the pin probe
        before any request is sent. The pid of a child we start is
        recorded as belt-and-braces; the pin is what decides trust.
        Raises chia.SageError if Sage cannot be brought up or does not
        present the pinned certificate.
        """
        if not self.cfg.get("chia_enabled", True):
            raise chia.SageError("chia is not enabled in this install")
        if self._sage_rpc_ready():
            if self._sage_proc is None or self._sage_proc.poll() is not None:
                # Nobody we started is alive, yet the port answers.
                self._sage_listener_preexisting = True
            self._sage_probe()
            return
        if self._sage_proc is not None and self._sage_proc.poll() is None:
            # We started one and it's still alive but not answering yet —
            # give it a moment rather than spawning a second.
            pass
        else:
            sage_bin = self.chia_cfg.get("sage_bin")
            data_home = self.chia_cfg.get("sage_data_home")
            if not sage_bin or not os.access(sage_bin, os.X_OK):
                raise chia.SageError(
                    "no usable sage_bin configured — cannot start Sage RPC")
            if not data_home:
                raise chia.SageError(
                    "no chia.sage_data_home configured — cannot start Sage RPC")
            os.makedirs(data_home, mode=0o700, exist_ok=True)
            env = dict(os.environ)
            env["XDG_DATA_HOME"] = data_home  # sage-cli: data_dir()/com.rigidnetwork.sage
            log_path = os.path.join(self.config_dir, "sage-rpc.log")
            try:
                logf = open(log_path, "a")
                self._sage_proc = subprocess.Popen(
                    [sage_bin, "rpc", "start"], env=env,
                    stdout=logf, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL, start_new_session=True)
            except Exception as e:
                raise chia.SageError(f"could not start sage rpc: {e}") from e
            self._sage_started_pid = self._sage_proc.pid
            self._sage_listener_preexisting = False
        deadline = time.time() + 45
        while time.time() < deadline:
            if self._sage_rpc_ready():
                self._sage_probe()
                return
            if self._sage_proc is not None and self._sage_proc.poll() is not None:
                raise chia.SageError(
                    f"sage rpc exited with code {self._sage_proc.returncode} "
                    "— see sage-rpc.log")
            time.sleep(1)
        raise chia.SageError(
            "sage rpc did not answer on its port within 45s — see sage-rpc.log")

    def _sage_probe(self) -> None:
        """Handshake with the listener and verify the certificate pin
        before anything is sent. Called whenever the port answers — both
        for a child we started and for a pre-existing listener."""
        try:
            self._sage_client().probe()
        except chia.SageError as e:
            origin = ("a listener that was already on the port"
                      if getattr(self, "_sage_listener_preexisting", False)
                      else "the Sage child this daemon started")
            raise chia.SageError(
                f"refusing {origin} (port "
                f"{int(self.chia_cfg.get('rpc_port', 9257))}): {e}") from e

    def _chia_expected_fingerprint(self, chain):
        """The daemon's wallet fingerprint for `chain`, derived locally."""
        master_sk = self._chia_master_sk(chain)
        from spellbook import chia_sign
        return chia.chia_fingerprint(chia_sign.pk_bytes(master_sk).hex())

    @staticmethod
    def _sage_fingerprints(rpc) -> set:
        have = set()
        for k in rpc.get_keys():
            try:
                have.add(int(k.get("fingerprint")))
            except (TypeError, ValueError):
                continue
        return have

    def _chia_wallet(self, rpc, chain):
        """Select the daemon-owned wallet for `chain` on Sage.

        Switches Sage to the chain's network and logs in by the locally
        derived fingerprint. The key is NEVER imported here: provisioning
        (`spellbook sage-provision`, a one-time human step at install)
        is the only path that sends the secret to Sage, and the daemon
        fails closed when the fingerprint is absent. The legacy runtime
        import survives only behind `chia.sage_runtime_key_import: true`,
        which is documented as unsafe and defaults off.
        Returns (fingerprint, address).

        In standard mode the provisioned key is the BLS key_gen master key,
        so Sage operates the exact wallet the mnemonic opens in stock Sage —
        the daemon and Sage agree on every address.

        Every balance read goes through here. Sage's /get_sync_status
        reports whichever wallet was logged in last, so a foreign wallet
        left selected by earlier tooling (e.g. a drill script that logged
        into the destination wallet to derive its address) would otherwise
        make status report someone else's balance as the agent's. O10
        requires the agent to surface its own balance/address, so status
        selects the daemon's own wallet first.
        """
        network = chia.NETWORKS[chain]
        rpc.set_network(network)
        expected_fp = self._chia_expected_fingerprint(chain)
        if expected_fp not in self._sage_fingerprints(rpc):
            if not self.chia_cfg.get("sage_runtime_key_import", False):
                raise chia.SageError(
                    f"Sage holds no key with fingerprint {expected_fp} — "
                    "the wallet is not provisioned; run `spellbook "
                    f"sage-provision --config-dir <prefix> --chain {chain}` "
                    "once as the daemon user (the daemon never imports "
                    "keys at runtime)")
            self._sage_import_key(rpc, chain, expected_fp)
        rpc.login(expected_fp)
        return expected_fp, rpc.wallet_address(expected_fp, network)

    def _sage_import_key(self, rpc, chain, expected_fp) -> int:
        """Send the derived master key to Sage once, verifying the returned
        fingerprint locally — never trusting the RPC's word for which key
        it imported. Only provisioning (or the unsafe runtime flag) calls
        this, and only over a pinned connection."""
        master_sk = self._chia_master_sk(chain)
        got = rpc.import_key("spellbook-default", master_sk.hex())
        if got != expected_fp:
            raise chia.SageError(
                f"imported fingerprint {got} != derived {expected_fp} "
                "— refusing to use an unexpected key")
        return got

    def sage_provision(self, chain: str = "chia-testnet") -> dict:
        """One-time provisioning (`spellbook sage-provision`): start Sage,
        pin its certificate into the daemon config, and import the
        daemon's key if Sage does not already hold it.

        Returns {"fingerprint", "cert_fingerprint", "imported": bool,
        "address"}. Writes chia.sage_cert_fingerprint into spellbook.json
        (atomic, mode 600) when it is not recorded yet; a recorded pin that
        no longer matches wallet.crt fails closed inside SageRpc.
        """
        if chain not in chia.NETWORKS:
            raise chia.SageError(f"unknown Chia chain {chain!r}")
        if self._signing_seed() is None:
            raise chia.SageError("no seed configured — nothing to provision")
        self._ensure_sage_rpc()
        rpc = self._sage_client()
        rpc.set_network(chia.NETWORKS[chain])
        expected_fp = self._chia_expected_fingerprint(chain)
        imported = False
        if expected_fp not in self._sage_fingerprints(rpc):
            self._sage_import_key(rpc, chain, expected_fp)
            imported = True
        rpc.login(expected_fp)
        addr = rpc.wallet_address(expected_fp, chia.NETWORKS[chain])
        if not self.chia_cfg.get("sage_cert_fingerprint"):
            cfg_path = os.path.join(self.config_dir, "spellbook.json")
            with open(cfg_path) as f:
                raw = json.load(f)
            raw.setdefault("chia", {})["sage_cert_fingerprint"] = rpc.pin
            _atomic_write_json(cfg_path, raw)
            self.chia_cfg["sage_cert_fingerprint"] = rpc.pin
        return {"fingerprint": expected_fp, "cert_fingerprint": rpc.pin,
                "imported": imported, "address": addr}

    # The six standing requirements for any token launch, mint, or
    # issuance. mint_gate.json must attest ALL of them, name the EXACT
    # canonical digests of the queued intents it authorizes, bind the
    # network, and carry an expiry. The human writes that file with their
    # own tooling — the agent has no route that writes it, so queue
    # approval alone can never open it.
    #
    # Gate schema (strict — unknown keys are refused):
    #   {
    #     "attestations": {
    #       "receive_95_percent_supply": true,
    #       "majority_holder": true,
    #       "hold_at_least_1_percent": true,
    #       "articles_of_description": true,
    #       "metadata_set": true,
    #       "website_exists": true
    #     },
    #     "granted_by": "<human identifier>",
    #     "digests": ["<64-hex sha256 of the canonical queued params>"],
    #     "network": "testnet11",
    #     "expires_at": <epoch seconds>
    #   }
    # The digest is sha256(json.dumps(params, sort_keys=True)) over the
    # exact stored queue params — the same bytes the ledger's canon_digest
    # covers. The human reads it from the decoded queue listing
    # ("canon_digest") before writing the gate file. Each digest is
    # one-shot: the first execution attempt consumes it, and a consumed
    # digest never authorizes again.
    _MINT_GATE_INTENTS = {"cat_issue", "nft_mint", "option_mint"}
    _MINT_GATE_ATTESTATIONS = (
        "receive_95_percent_supply",
        "majority_holder",
        "hold_at_least_1_percent",
        "articles_of_description",
        "metadata_set",
        "website_exists",
    )
    _MINT_GATE_TOP_KEYS = frozenset(
        {"attestations", "granted_by", "digests", "network", "expires_at"})

    @staticmethod
    def _mint_intent_digest(params: dict) -> str:
        """Canonical digest of the exact queued params the gate authorizes."""
        return hashlib.sha256(
            json.dumps(params, sort_keys=True).encode()).hexdigest()

    def _mint_consumed_digests(self) -> set:
        """Digests already consumed by the one-shot gate. Fail closed: an
        unreadable consumption record refuses every mint."""
        try:
            with open(self.mint_gate_consumed_path) as f:
                data = json.load(f)
        except OSError:
            return set()
        except ValueError:
            raise chia.SageError(
                "consumed-digest store is corrupt — refusing every mint "
                "until the human repairs or removes "
                "mint_gate_consumed.json")
        if not isinstance(data, dict) or not isinstance(
                data.get("digests"), list):
            raise chia.SageError(
                "consumed-digest store has a bad shape — refusing every "
                "mint until the human repairs or removes "
                "mint_gate_consumed.json")
        return {d for d in data["digests"] if isinstance(d, str)}

    def _mint_consume_digest(self, digest: str) -> None:
        consumed = self._mint_consumed_digests()
        consumed.add(digest)
        _atomic_write_json(self.mint_gate_consumed_path,
                           {"digests": sorted(consumed)})

    def _check_mint_gate(self, params: dict) -> None:
        """Refuse mint/issuance execution unless the human's mint gate is
        open for the EXACT canonical digest of these params, on this
        network, before expiry, with all six attestations. Read fresh every
        time — no caching, no bypass.

        One-shot: a passing check consumes the digest BEFORE execution
        proceeds, so the grant authorizes exactly one execution attempt
        even if the daemon crashes mid-flight. A failed check consumes
        nothing and triggers no RPC attempt."""
        intent = params.get("intent")
        if intent not in self._MINT_GATE_INTENTS:
            raise chia.SageError(
                f"mint gate invoked for non-mint intent {intent!r} — "
                "refusing")
        canon = json.dumps(params, sort_keys=True).encode()
        digest = hashlib.sha256(canon).hexdigest()
        problems = []

        gate = None
        try:
            with open(self.mint_gate_path) as f:
                gate = json.load(f)
        except (OSError, ValueError):
            gate = None
        if not isinstance(gate, dict):
            problems.append("mint_gate.json is missing or not a JSON object")
        else:
            unknown = set(gate) - self._MINT_GATE_TOP_KEYS
            if unknown:
                problems.append(
                    "unknown top-level keys: " + ", ".join(sorted(unknown)))
            atts = gate.get("attestations")
            if not isinstance(atts, dict):
                problems.append("attestations is not an object")
            else:
                unknown_atts = set(atts) - set(self._MINT_GATE_ATTESTATIONS)
                if unknown_atts:
                    problems.append("unknown attestations: " +
                                    ", ".join(sorted(unknown_atts)))
                missing = [a for a in self._MINT_GATE_ATTESTATIONS
                           if atts.get(a) is not True]
                if missing:
                    problems.append("missing attestations: " +
                                    ", ".join(missing))
            granted_by = gate.get("granted_by")
            if not isinstance(granted_by, str) or not granted_by.strip():
                problems.append("granted_by is not set")
            digests = gate.get("digests")
            if (not isinstance(digests, list) or not digests or not all(
                    isinstance(d, str) and len(d) == 64 and
                    all(c in "0123456789abcdef" for c in d.lower())
                    for d in digests)):
                problems.append(
                    "digests must be a non-empty list of 64-hex digests")
            network = gate.get("network")
            if not isinstance(network, str) or not network:
                problems.append("network is not set")
            elif network not in set(chia.NETWORKS.values()):
                problems.append(f"unknown network {network!r}")
            expires_at = gate.get("expires_at")
            if (isinstance(expires_at, bool) or
                    not isinstance(expires_at, (int, float)) or
                    expires_at <= 0):
                problems.append("expires_at must be a positive epoch time")
            # Cross-checks against this execution (only meaningful when the
            # shape above parsed; each appends rather than short-circuits so
            # the refusal reason lists everything wrong at once).
            if not problems:
                try:
                    consumed = self._mint_consumed_digests()
                except chia.SageError as e:
                    problems.append(str(e))
                else:
                    if digest in consumed:
                        problems.append(
                            "this grant was already consumed (one-shot) — "
                            "the human must open a fresh gate for another "
                            "attempt")
                if digest not in [d.lower() for d in digests]:
                    problems.append(
                        f"digest {digest} is not authorized by the gate")
                want_network = chia.NETWORKS.get(params.get("chain"))
                if network != want_network:
                    problems.append(
                        f"gate is for network {network!r}, this execution "
                        f"is on {want_network!r}")
                if time.time() > expires_at:
                    problems.append("gate has expired")

        if problems:
            self.ledger.append("mint-gate", canon, None,
                               "mint-gate-refused:" + "; ".join(problems))
            raise chia.SageError(
                "mint/issuance gate is closed: " + "; ".join(problems) +
                ". The human opens it with their own tooling via "
                "mint_gate.json (six attestations + granted_by + exact "
                "intent digests + network + expires_at); queue approval "
                "alone never opens it.")
        # Open: consume the digest first (one-shot), then let execution
        # proceed. A crash between here and the RPC still burns the grant —
        # that is the point: one grant, one attempt, never a replay.
        self._mint_consume_digest(digest)
        self.ledger.append("mint-gate", canon, None,
                           f"mint-gate-open:{intent}:{digest}")

    def _execute_chia_spend(self, params: dict) -> dict:
        """Dispatch to the Sage or relay Chia spend path.

        The relay path is selected when EITHER the per-network
        `chia.relay_urls` map (new installs) or the legacy flat
        `chia.relay_url` (single-network installs) is set. Precedence
        inside the relay path: relay_urls[<network>] wins over the flat
        relay_url. Otherwise the Sage RPC path is used (default, unchanged).

        CAT and NFT assets always take the Sage path — the HTTPS relay is
        native-XCH only (it builds standard-puzzle spends via chia_sign).
        The asset was validated at request time; re-validating here is the
        execute-time second layer.

        Offer intents always take the Sage path — offer construction,
        taking, and cancellation are wallet-local Sage operations the
        relay deliberately does not expose.
        """
        intent = params.get("intent")
        if intent in self._MINT_GATE_INTENTS:
            # Six-gate rule: token launches, mints, and issuance execute
            # only when the human has separately opened the mint gate for
            # the exact canonical digest of these params. Queue approval
            # is not enough.
            self._check_mint_gate(params)
        if intent == "forge_swap":
            return self._execute_forge_swap(params)
        if intent == "offer_make":
            if params.get("transport") == "native":
                return self._execute_offer_make_native(params)
            return self._execute_offer_make_via_sage(params)
        if intent == "offer_take":
            if params.get("transport") == "native":
                return self._execute_offer_take_native(params)
            return self._execute_offer_take_via_sage(params)
        if intent == "offer_cancel":
            if params.get("transport") == "native":
                return self._execute_offer_cancel_native(params)
            return self._execute_offer_cancel_via_sage(params)
        if intent == "nft_mint":
            return self._execute_nft_mint_via_sage(params)
        if intent == "nft_assign_did":
            return self._execute_nft_assign_did_via_sage(params)
        if intent == "did_create":
            return self._execute_did_create_via_sage(params)
        if intent == "did_transfer":
            return self._execute_did_transfer_via_sage(params)
        if intent == "did_normalize":
            return self._execute_did_normalize_via_sage(params)
        if intent == "option_mint":
            return self._execute_option_mint_via_sage(params)
        if intent == "option_transfer":
            return self._execute_option_transfer_via_sage(params)
        if intent == "option_exercise":
            return self._execute_option_exercise_via_sage(params)
        if intent == "cat_issue":
            return self._execute_cat_issue_via_sage(params)
        if intent == "clawback_finalize":
            return self._execute_clawback_finalize_via_sage(params)
        if intent == "coin_combine":
            return self._execute_coin_combine_via_sage(params)
        if intent == "coin_split":
            return self._execute_coin_split_via_sage(params)
        if intent == "coin_autocombine":
            return self._execute_coin_autocombine_via_sage(params)
        if intent == "bulk_send":
            return self._execute_bulk_send_via_sage(params)
        if intent == "multi_send":
            return self._execute_multi_send_via_sage(params)
        kind, _ = chia_asset_kind(params.get("asset", "native"))
        if kind != "native":
            return self._execute_chia_spend_via_sage(params)
        if self.chia_cfg.get("relay_urls") or self.chia_cfg.get("relay_url"):
            return self._execute_chia_spend_via_relay(params)
        return self._execute_chia_spend_via_sage(params)

    def _chia_relay_rpc(self, network: str):
        """Build the relay client for a Chia network (SPEC §10).

        Token sources for ``chia.relay_token`` (checked in order):
          - ``"env:VAR"`` — value from the process environment.
          - ``"connector:<id>"`` — fresh authd surrogate per request;
            the raw token never lives in this process (connectors.py).
          - literal token (>= 16 chars) — legacy.
        """
        relay_urls = self.chia_cfg.get("relay_urls", {})
        relay_url = relay_urls.get(network) or self.chia_cfg.get("relay_url")
        if not relay_url:
            raise chia_relay.RelayError(
                f"no relay configured for {network} — refusing")
        token = self.chia_cfg.get("relay_token") or os.environ.get(
            "SPELLBOOK_RELAY_TOKEN", "")
        if token.startswith("env:"):
            token = os.environ.get(token[4:], "")
        token_provider = None
        if token.startswith("connector:"):
            # Connector-backed credential (Secure Vault): the raw token is
            # never in this process — a fresh surrogate is resolved from
            # authd for every relay request and swapped for the real
            # credential by the egress layer.
            from . import connectors
            host = urllib.parse.urlparse(relay_url).hostname or ""
            token_provider = connectors.connector_token_provider(
                token[len("connector:"):], allowed_hosts=(host,))
            token = ""
        rpc = chia_relay.RelayRpc(relay_url, token,
                                  token_provider=token_provider)
        return rpc

    def _coinset_may_answer(self, err: Exception) -> bool:
        """May a failed relay read go to coinset.org instead? Only when the
        operator turned it on, and only when the relay is down: a refusal or
        a wrong network is an answer, not an outage."""
        from spellbook import chia_relay
        return (self.chia_cfg.get("coinset_fallback") is True
                and isinstance(err, chia_relay.RelayDown))

    def _read_coins(self, chain: str, puzzle_hashes: list) -> list:
        """Coins at these puzzle hashes, from the relay."""
        from spellbook import chia_relay
        network = chia.NETWORKS[chain]
        try:
            return self._chia_relay_rpc(network).coins(puzzle_hashes, network)
        except chia_relay.RelayError as e:
            if not self._coinset_may_answer(e):
                raise
            return chia_relay.CoinsetReads(network).coins(puzzle_hashes)

    def _read_coin_ids(self, chain: str, coin_ids: list) -> dict:
        from spellbook import chia_relay
        network = chia.NETWORKS[chain]
        try:
            return self._chia_relay_rpc(network).coin_ids(coin_ids, network)
        except chia_relay.RelayError as e:
            if not self._coinset_may_answer(e):
                raise
            return chia_relay.CoinsetReads(network).coin_ids(coin_ids)

    def _execute_chia_spend_via_relay(self, params: dict) -> dict:
        """Build, sign (locally), and broadcast an approved XCH transfer
        via the spellbook-chia-relay.

        Flow: derive the KDF wallet key locally, compute our puzzle hashes
        (indices 0..N), fetch coins from the relay, select coins covering
        amount+fee, build + sign the spend bundle with chia_sign.py (keys
        never leave this machine), broadcast via the relay, and return the
        created coin id as the ledger reference.

        Returns {"submitted": True, "tx_hash": <coin id>, ...}.
        Raises chia_relay.RelayError on any failure — a spend that never
        left the machine records nothing and consumes no velocity.
        """
        from spellbook import chia_relay, chia_sign
        kind, _ = chia_asset_kind(params.get("asset", "native"))
        if kind != "native":
            raise chia_relay.RelayError(
                "relay path is native-XCH only — CAT/NFT spends go through "
                "Sage RPC (/send_cat, /transfer_nfts)")
        chain = params["chain"]
        network = chia.NETWORKS[chain]
        if chain == "chia-mainnet" and not self.chia_cfg.get(
                "mainnet_submit_enabled"):
            raise chia_relay.RelayError(
                "mainnet submission refused for chia-mainnet — needs the "
                "separately-authorized mainnet_submit_enabled flag (§10.14-17)")
        if self._signing_seed() is None:
            raise chia_relay.RelayError("no seed configured — cannot sign")
        if params.get("amount_wei") is not None or params.get("amount_lamports") is not None:
            raise chia_relay.RelayError(
                "wei/lamports on a Chia chain — schema misuse, refusing")
        dest = params.get("destination", "")
        prefix = chia.PREFIXES[network]
        if not isinstance(dest, str) or not dest.startswith(prefix):
            raise chia_relay.RelayError(
                f"bad destination for {chain}: expected a {prefix}... address")
        amount = params["amount_mojos"]
        fee = int(self.chia_cfg.get("fee_mojos", 0))

        # Dual-network wallets: one seed serves testnet11 and mainnet (the
        # KDF derives per-chain keys; only the bech32m HRP differs). Relays
        # are per-network — a testnet relay must never see a mainnet bundle.
        # `relay_urls` maps network name -> URL; the legacy flat `relay_url`
        # is kept as a fallback for single-network installs.
        rpc = self._chia_relay_rpc(network)

        # Verify the relay is on the expected network before touching keys.
        st = rpc.status(network)
        if st.get("network") != network:
            raise chia_relay.RelayError(
                f"relay network {st.get('network')!r} != expected {network!r} "
                "— refusing")

        # Derive our wallet master key locally. In KDF mode the label matches
        # the Sage path ("default") so both transports use the same wallet;
        # in standard mode it is the BLS key_gen master key (same for both
        # networks — only the bech32m HRP differs).
        master_sk = self._chia_master_sk(chain)
        # Scan the first N derivation indices for coins — standard puzzle
        # hashes first (puzzle_hashes[0] is the primary receive/change
        # address), then the pre-fix legacy hashes so coins received
        # before the S1 fix stay visible and get swept.
        puzzle_hashes, index_for_ph = self._own_puzzle_hashes(chain)

        coins = rpc.coins(puzzle_hashes, network)
        unspent = [c for c in coins if c.get("spent_height") is None]
        # Sort by amount descending for simple largest-first selection.
        unspent.sort(key=lambda c: int(c.get("amount_mojos", 0)),
                     reverse=True)
        need = amount + fee
        # Never spend a coin committed to an open offer — it is
        # encumbered until the offer is taken, cancelled, or expires.
        encumbered = self._open_offer_coin_ids()
        selected = []
        total = 0
        for c in unspent:
            if c.get("coin_id") in encumbered:
                continue
            selected.append(c)
            total += int(c["amount_mojos"])
            if total >= need:
                break
        if total < need:
            raise chia_relay.RelayError(
                f"insufficient balance via relay: have {total} mojos, "
                f"need {need}")

        # Build outputs: destination + change back to our first address.
        change_ph_hex = puzzle_hashes[0]
        change = total - amount - fee
        dest_ph = chia_sign.puzzle_hash_for_address(dest)
        outputs = [(dest_ph, amount)]
        if change > 0:
            outputs.append((bytes.fromhex(change_ph_hex), change))
        elif change < 0:
            raise chia_relay.RelayError("negative change — refusing")

        # Build and sign one spend per selected coin (keys stay local).
        spends = []
        for c in selected:
            ph_hex = c["puzzle_hash"]
            idx = index_for_ph.get(ph_hex)
            if idx is None:
                raise chia_relay.RelayError(
                    f"coin puzzle hash {ph_hex[:16]}… not in our key set "
                    "— refusing")
            coin = (bytes.fromhex(c["parent_coin_info"]),
                    bytes.fromhex(ph_hex),
                    int(c["amount_mojos"]))
            # Split outputs across spends: first spend pays dest+change,
            # subsequent spends just consolidate to our change address.
            # (Simple single-spend path: use the first coin if it covers.)
            spends.append(chia_sign.build_standard_spend(
                master_sk, idx, coin, outputs, network))
            # For now only single-coin spends are supported; multi-coin
            # needs output splitting across spends.
            break
        if len(selected) > 1:
            raise chia_relay.RelayError(
                "multi-coin selection not yet supported via relay — "
                "fund a single coin covering the amount")

        # Coin ids are computed from the coins we signed, before anything is
        # sent — never read from the relay's answer.
        spent = selected[0]
        spent_id = chia_sign.coin_id(
            bytes.fromhex(spent["parent_coin_info"]),
            bytes.fromhex(spent["puzzle_hash"]), int(spent["amount_mojos"]))
        coin_id = chia_sign.coin_id(spent_id, dest_ph, amount).hex()
        res = self._relay_submit(
            rpc, chia_sign.build_spend_bundle(spends), network)
        status_name = res.get("status_name") or res.get("status", "")
        # tx_hash is the mempool ack; the stable ledger reference is the
        # created coin id (first CREATE_COIN output).
        # "from" is the bech32m address of our change/index-0 puzzle hash
        # (txch1… on testnet11, xch1… on mainnet) — not raw puzzle-hash hex.
        hrp = prefix[:-1] if prefix.endswith("1") else prefix
        from_addr = chia_sign.address_for_puzzle_hash(
            bytes.fromhex(puzzle_hashes[0]), hrp)
        out = {"submitted": True, "tx_hash": res.get("txid"),
               "coin_id": coin_id, "from": from_addr,
               "mempool_status": status_name}
        # Opt-in on-chain confirmation (chia.confirm_spends): poll the
        # spent coin until spent_height is set. Default off — the mempool
        # ack above is the recorded result; confirmation is a stronger
        # claim that blocks up to the relay timeout.
        if self.chia_cfg.get("confirm_spends"):
            conf = chia_relay.wait_for_confirmation(
                rpc, spent_id.hex(), network=network)
            out["confirmed_height"] = conf.get("spent_height")
        return out

    def _chia_sage_rpc(self, chain: str):
        """Start/connect Sage RPC and select the daemon's wallet for `chain`.

        Shared setup for all Sage-path Chia spends (XCH, CAT, NFT) and
        status reads: ensures `sage rpc start` answers and presents the
        pinned certificate, switches to the chain's network, and logs in
        the daemon's provisioned BLS key by fingerprint. Returns
        (rpc, fingerprint, sender_address).
        """
        self._ensure_sage_rpc()
        rpc = self._sage_client()
        expected_fp, sender = self._chia_wallet(rpc, chain)
        return rpc, expected_fp, sender

    def _chia_sage_guards(self, params: dict, chain: str) -> tuple:
        """Fail-fast checks shared by every Sage-path Chia spend.

        Returns (network, destination, amount_mojos). Raises chia.SageError
        on mainnet-without-flag, missing seed, wrong amount field, or a
        destination with the wrong address prefix.
        """
        network = chia.NETWORKS[chain]
        if chain == "chia-mainnet" and not self.chia_cfg.get(
                "mainnet_submit_enabled"):
            raise chia.SageError(
                "mainnet submission refused for chia-mainnet — needs the "
                "separately-authorized mainnet_submit_enabled flag (§10.14-17)")
        if self._signing_seed() is None:
            raise chia.SageError("no seed configured — cannot sign")
        if params.get("amount_wei") is not None or params.get(
                "amount_lamports") is not None:
            raise chia.SageError(
                "wei/lamports on a Chia chain — schema misuse, refusing")
        dest = params.get("destination", "")
        prefix = chia.PREFIXES[network]
        if not isinstance(dest, str) or not dest.startswith(prefix):
            raise chia.SageError(
                f"bad destination for {chain}: expected a {prefix}... address")
        amount = params["amount_mojos"]
        return network, dest, amount

    def _execute_chia_cat_spend_via_sage(self, params: dict,
                                         asset_id: str) -> dict:
        """Build, sign, and submit an approved CAT transfer via Sage RPC.

        Flow mirrors the XCH Sage path: guards, wallet selection, balance
        check against /get_cats, /send_cat with auto_submit, then
        verification — the outgoing transaction must appear in
        /get_transactions carrying a created CAT coin to the approved
        destination with the approved amount and the CAT asset id echoed
        on the coin record. The created CAT coin id is the ledger
        reference. Raises chia.SageError on any failure, and
        chia.BroadcastUnknown when the send may have broadcast but the
        matching transaction never appeared (the caller's unknown-fate
        rule applies: never retry, never reuse the queue id).
        """
        chain = params["chain"]
        network, dest, amount = self._chia_sage_guards(params, chain)
        rpc, _, sender = self._chia_sage_rpc(chain)
        fee = int(self.chia_cfg.get("fee_mojos", 0))
        cat_bal = chia.cat_balance(rpc, asset_id)
        if cat_bal < amount:
            raise chia.SageError(
                f"insufficient CAT balance: have {cat_bal} mojos of "
                f"{asset_id[:16]}…, need {amount}")
        xch_bal = chia.amount_to_int(rpc.sync_status()["selectable_balance"])
        if xch_bal < fee:
            raise chia.SageError(
                f"insufficient XCH for fee: have {xch_bal} mojos, "
                f"need {fee}")
        t0 = time.time()
        rpc.send_cat(asset_id, dest, amount, fee,
                     memos=[str(params.get("purpose", ""))[:64]])
        self._in_flight = ""  # submitted; its coin id is not known yet
        # The approved intent, re-checked against the on-wallet transaction
        # record: destination, amount, AND asset id must all match.
        tx = chia.wait_for_outgoing(rpc, dest, amount, t0,
                                    asset_ref=asset_id,
                                    timeout_s=self._sage_wait_timeout_s())
        coin_id = None
        for coin in tx.get("created", []):
            if ((coin.get("address") or "").lower() == dest.lower()
                    and chia.amount_to_int(coin.get("amount")) == amount
                    and isinstance(coin.get("asset_id"), str)
                    and coin["asset_id"].lower() == asset_id.lower()):
                coin_id = coin.get("coin_id")
                break
        if not coin_id:
            raise chia.SageError(
                "outgoing transaction found but no created coin matches the "
                "approved destination+amount+asset — refusing to report "
                "success")
        return {"submitted": True, "tx_hash": coin_id,
                "coin_id": coin_id, "from": sender,
                "tx_height": tx.get("height"), "asset_id": asset_id}

    def _execute_chia_nft_spend_via_sage(self, params: dict,
                                         nft_ref: str) -> dict:
        """Transfer an approved NFT to a new owner via Sage RPC.

        The NFT is a singleton: amount is 1 (validated at request time and
        re-checked here). Flow: guards, wallet selection, XCH fee-balance
        check, /transfer_nfts with auto_submit, then verification — the
        exact approved NFT coin must be consumed and a coin created to the
        approved destination. The new coin id is the ledger reference.
        Raises chia.SageError on any failure, and chia.BroadcastUnknown on
        unknown fate (same no-retry rule as every other spend).
        """
        chain = params["chain"]
        network, dest, amount = self._chia_sage_guards(params, chain)
        if amount != 1:
            raise chia.SageError(
                "NFT transfer amount must be 1 — refusing schema misuse")
        rpc, _, sender = self._chia_sage_rpc(chain)
        fee = int(self.chia_cfg.get("fee_mojos", 0))
        xch_bal = chia.amount_to_int(rpc.sync_status()["selectable_balance"])
        if xch_bal < fee:
            raise chia.SageError(
                f"insufficient XCH for fee: have {xch_bal} mojos, "
                f"need {fee}")
        t0 = time.time()
        rpc.transfer_nfts([nft_ref], dest, fee)
        self._in_flight = ""  # submitted; its coin id is not known yet
        tx = chia.wait_for_nft_transfer(rpc, nft_ref, dest, t0,
                                        timeout_s=self._sage_wait_timeout_s())
        coin_id = None
        for coin in tx.get("created", []):
            if (coin.get("address") or "").lower() == dest.lower():
                coin_id = coin.get("coin_id")
                break
        if not coin_id:
            raise chia.SageError(
                "NFT transfer transaction found but no created coin pays "
                "the approved destination — refusing to report success")
        return {"submitted": True, "tx_hash": coin_id,
                "coin_id": coin_id, "from": sender,
                "tx_height": tx.get("height"), "nft_id": nft_ref}

    def _execute_offer_make_via_sage(self, params: dict) -> dict:
        """Create an approved offer via Sage RPC (off-chain — no broadcast).

        Flow: guards, wallet selection, re-validation of the queued legs
        (never trust the queue entry shape blindly), balance check for the
        offered side, /make_offer, then verification — the offer record
        must exist via /get_offer with an open status. Returns
        {"submitted": False, "offer_id", "offer", ...}: nothing left the
        machine, so velocity counts the encumbered legs and the ledger
        records the offer_id as the reference. Raises chia.SageError on
        any failure — a make that never completed records nothing.
        """
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        offered = _validate_offer_legs(params["offered"], "offered")
        requested = _validate_offer_legs(params["requested"], "requested")
        rpc, _, _ = self._chia_sage_rpc(chain)
        fee = params.get("fee_mojos", 0)
        self._check_offer_balances(rpc, offered, fee)
        res = rpc.make_offer(
            [{"asset": a, "amount_mojos": m} for a, m in offered],
            [{"asset": a, "amount_mojos": m} for a, m in requested],
            fee_mojos=fee,
            receive_address=params.get("receive_address"),
            expires_at_second=params.get("expires_at_second"))
        # The signed offer exists: whoever holds it can fill it.
        self._in_flight = offer_id = res["offer_id"]
        rec = rpc.get_offer(offer_id)
        if rec.get("status") not in ("pending", "active"):
            raise chia.SageError(
                f"offer {offer_id[:16]}… created but status is "
                f"{rec.get('status')!r} — human must reconcile")
        return {"submitted": False, "offer_id": offer_id,
                "offer": res["offer"],
                "note": f"offer {offer_id} created off-chain "
                        f"(status {rec.get('status')})"}

    def _execute_offer_take_via_sage(self, params: dict) -> dict:
        """Take an approved offer via Sage RPC (on-chain spend of our side).

        Flow: guards, wallet selection, re-view of the offer — it must
        still be open AND its legs must equal the request-time terms (the
        offer string is immutable, so this is belt-and-braces),
        balance check for what we give, /take_offer with auto_submit,
        then verification — the transaction must appear in Sage's pending
        transactions. Raises chia.SageError on any failure, and
        chia.BroadcastUnknown when the take may have broadcast but never
        appeared (never retry, never reuse).
        """
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        offer = params["offer"]
        rpc, _, _ = self._chia_sage_rpc(chain)
        seen = rpc.view_offer(offer)
        if seen.get("status") not in ("pending", "active"):
            raise chia.SageError(
                "offer is no longer takeable "
                f"(status {seen.get('status')!r}) — refusing")
        summary = seen.get("offer") or {}
        give = _summary_legs(summary, "taker")
        get = _summary_legs(summary, "maker")
        want_give = [(it["asset"], it["amount_mojos"])
                     for it in params["_give"]]
        want_get = [(it["asset"], it["amount_mojos"])
                    for it in params["_get"]]
        if give != want_give or get != want_get:
            raise chia.SageError(
                "offer terms changed since approval — refusing to take")
        fee = params.get("fee_mojos", 0)
        self._check_offer_balances(rpc, give, fee)
        res = rpc.take_offer(offer, fee_mojos=fee, auto_submit=True)
        self._in_flight = ""  # submitted
        tx_id = res.get("transaction_id")
        if not tx_id:
            raise chia.SageError(
                f"/take_offer gave no transaction_id: {str(res)[:200]}")
        if not self._wait_pending_tx(rpc, tx_id,
                                     timeout_s=self._sage_wait_timeout_s()):
            raise chia.BroadcastUnknown(
                tx_id, "take_offer submitted but the transaction never "
                "appeared in pending transactions — broadcast, confirmation "
                "unknown; do not retry blindly")
        return {"submitted": True, "tx_hash": tx_id,
                "give": params["_give"], "get": params["_get"]}

    def _execute_offer_cancel_via_sage(self, params: dict) -> dict:
        """Cancel approved offer(s) via Sage RPC (on-chain coin spends).

        Flow: guards, wallet selection, re-verification that every offer
        is still open, /cancel_offer(s) with auto_submit, then
        verification — each offer record must flip to "cancelled". The
        first spent input coin id is the ledger reference. Raises
        chia.SageError on any failure, and chia.BroadcastUnknown when the
        cancel may have broadcast but the records never flipped (never
        retry, never reuse).
        """
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        ids = list(params["offer_ids"])
        rpc, _, _ = self._chia_sage_rpc(chain)
        for oid in ids:
            rec = rpc.get_offer(oid)
            if rec.get("status") not in ("pending", "active"):
                raise chia.SageError(
                    f"offer {oid[:16]}… is not open "
                    f"(status {rec.get('status')!r}) — refusing")
        fee = params.get("fee_mojos", 0)
        if len(ids) == 1:
            res = rpc.cancel_offer(ids[0], fee_mojos=fee, auto_submit=True)
        else:
            res = rpc.cancel_offers(ids, fee_mojos=fee, auto_submit=True)
        self._in_flight = ""  # submitted
        inputs = ((res.get("summary") or {}).get("inputs") or [])
        ref = inputs[0].get("coin_id") if inputs else ""

        def cancelled():
            try:
                return all((rpc.get_offer(oid) or {}).get("status")
                           == "cancelled" for oid in ids)
            except chia.SageError:
                return False  # a failed read is "not seen yet"
        deadline = time.time() + self._sage_wait_timeout_s()
        while time.time() < deadline:
            if cancelled():
                break
            time.sleep(5)
        if not cancelled():
            raise chia.BroadcastUnknown(
                ref, "cancel submitted but offer record(s) never flipped "
                "to cancelled — broadcast, confirmation unknown; do not "
                "retry blindly")
        return {"submitted": True, "tx_hash": ref or ids[0],
                "offer_ids": ids}

    # ---- native XCH offer path (chia_offer.py + relay, no Sage) ----

    def _offer_native_route(self, chain: str) -> bool:
        """True when the native offer path can serve this chain.

        The native route never calls _chia_sage_rpc: chain data comes
        from the relay and signing is local via chia_offer.py. Legs must
        all be native XCH (checked by the caller); the relay must be
        configured for the chain's network.
        """
        network = chia.NETWORKS.get(chain)
        if not network:
            return False
        urls = self.chia_cfg.get("relay_urls", {}) or {}
        return bool(urls.get(network) or self.chia_cfg.get("relay_url"))

    # -- atomic mode-600 offer storage under config_dir/offers --

    def _offer_store_dir(self) -> str:
        d = os.path.join(self.config_dir, "offers")
        os.makedirs(d, mode=0o700, exist_ok=True)
        return d

    def _offer_store(self, record: dict) -> None:
        """Persist an offer record atomically with mode 600.

        Writes to a temp file (mode 600 from creation — never
        world-readable) then os.replace, so a crash cannot leave a
        half-written record and the plaintext offer string is never
        exposed by file permissions.
        """
        d = self._offer_store_dir()
        path = os.path.join(d, record["offer_id"] + ".json")
        tmp = path + ".tmp"
        data = json.dumps(record, indent=2).encode()
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        os.replace(tmp, path)

    def _offer_load(self, offer_id: str):
        """Load a stored native offer record, or None."""
        path = os.path.join(self._offer_store_dir(), offer_id + ".json")
        try:
            with open(path, "r") as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def _offer_mark(self, offer_id: str, status: str,
                    extra: dict | None = None) -> None:
        rec = self._offer_load(offer_id)
        if rec is None:
            raise chia_relay.RelayError(
                f"offer {offer_id[:16]}… not in the local offer store — refusing")
        rec["status"] = status
        if extra:
            rec.update(extra)
        self._offer_store(rec)

    def _offer_list_local(self) -> list:
        """All stored native offer records (newest first)."""
        out = []
        try:
            names = os.listdir(self._offer_store_dir())
        except FileNotFoundError:
            return []
        for name in sorted(names):
            if not name.endswith(".json") or name.endswith(".tmp"):
                continue
            try:
                with open(os.path.join(self._offer_store_dir(), name)) as f:
                    out.append(json.load(f))
            except (OSError, ValueError):
                continue
        out.sort(key=lambda r: r.get("created_at", 0), reverse=True)
        return out

    # -- relay chain access: fresh read on every call --

    def _native_relay_coins(self, chain: str):
        """(rpc, network, master_sk, unspent, index_for_ph, puzzle_hashes).

        Fetches coins fresh from the relay on every call — the
        execute-time unspent-input recheck happens immediately before
        approved signing. Raises chia_relay.RelayError on any problem.
        """
        from spellbook import chia_relay, chia_sign
        network = chia.NETWORKS[chain]
        rpc = self._chia_relay_rpc(network)
        try:
            st = rpc.status(network)
        except chia_relay.RelayError as e:
            if not self._coinset_may_answer(e):
                raise
        else:
            if st.get("network") != network:
                raise chia_relay.RelayError(
                    f"relay network {st.get('network')!r} != expected "
                    f"{network!r} — refusing")
        master_sk = self._chia_master_sk(chain)
        puzzle_hashes, index_for_ph = self._own_puzzle_hashes(chain)
        coins = self._read_coins(chain, puzzle_hashes)
        unspent = [c for c in coins if c.get("spent_height") is None]
        return rpc, network, master_sk, unspent, index_for_ph, puzzle_hashes

    def _own_puzzle_hashes(self, chain: str) -> tuple:
        """(puzzle_hashes, index_for_ph) for every address this wallet owns.

        The standard puzzle hashes of the first ``relay_scan_indices``
        derivation indices come first — ``puzzle_hashes[0]`` is the
        primary (index 0, standard) receive and change puzzle hash —
        followed by the pre-fix legacy hashes for the same indices
        (chia_sign.scan_puzzle_hashes), so coins received at a legacy
        address are still scanned, spendable and sweepable. Nothing
        prints or hands out a legacy address.
        """
        master_sk = self._chia_master_sk(chain)
        scan_n = int(self.chia_cfg.get("relay_scan_indices", 10))
        return chia_sign.scan_puzzle_hashes(master_sk, scan_n)

    @staticmethod
    def _resolve_receive_address(network: str, recv, puzzle_hashes: list,
                                 index_for_ph: dict) -> tuple:
        """S2: where the requested leg of an offer WE make is paid.

        The requester may only name one of this wallet's OWN puzzle
        hashes (the scanned set, legacy included); ``None`` means the
        primary address (standard, index 0). Returns
        ``(address, puzzle_hash_bytes)``; raises ChiaSignError for an
        undecodable, wrong-network or foreign address. The approver sees
        the result in the queue entry — never an attacker-chosen payee
        behind a fair-looking swap.
        """
        hrp = chia_sign.ADDRESS_PREFIX[network]
        if recv is None:
            ph = bytes.fromhex(puzzle_hashes[0])
            return chia_sign.address_for_puzzle_hash(ph, hrp), ph
        if not isinstance(recv, str) or not recv:
            raise chia_sign.ChiaSignError("receive_address must be a string")
        if not recv.strip().lower().startswith(hrp + "1"):
            raise chia_sign.ChiaSignError(
                f"bad receive_address for {network}: expected a {hrp}1… address")
        ph = chia_sign.puzzle_hash_for_address(recv)
        if ph.hex() not in index_for_ph:
            raise chia_sign.ChiaSignError(
                "receive_address is not one of this wallet's own addresses "
                "(first relay_scan_indices derivation indices) — the "
                "requested leg of an offer always pays this wallet; refusing")
        return recv, ph

    def _open_offer_coin_ids(self) -> set:
        """Coin ids encumbered by locally-stored open native offers.

        A coin committed as a maker input to an open offer must not be
        selected for any other spend (regular transfer, another offer's
        make, or a take — including a self-take of that same offer,
        whose maker coins are spent by the offer's own spends inside the
        take bundle). Without this, the same coin can be selected twice
        and the bundle is rejected as a double-spend.
        """
        encumbered = set()
        for rec in self._offer_list_local():
            if rec.get("status") != "open":
                continue
            for mc in rec.get("maker_coins") or []:
                cid = mc.get("coin_id")
                if cid:
                    encumbered.add(cid)
        return encumbered

    def _native_select(self, unspent: list, index_for_ph: dict, need: int,
                       exclude: set | None = None):
        """Largest-first XCH input selection; returns ([XchInput], total).

        ``exclude``: coin ids to skip (encumbered by open offers).
        """
        from spellbook import chia_offer, chia_relay
        excluded = exclude or set()
        ordered = sorted(unspent,
                         key=lambda c: int(c.get("amount_mojos", 0)),
                         reverse=True)
        selected = []
        total = 0
        skipped = 0
        for c in ordered:
            if c.get("coin_id") in excluded:
                skipped += 1
                continue
            ph_hex = c["puzzle_hash"]
            idx = index_for_ph.get(ph_hex)
            if idx is None:
                raise chia_relay.RelayError(
                    f"coin puzzle hash {ph_hex[:16]}… not in our key set "
                    "— refusing")
            selected.append(chia_offer.XchInput(
                bytes.fromhex(c["parent_coin_info"]),
                bytes.fromhex(ph_hex),
                int(c["amount_mojos"]), idx))
            total += int(c["amount_mojos"])
            if total >= need:
                break
        if total < need:
            raise chia_relay.RelayError(
                f"insufficient XCH via relay: have {total} mojos, need {need}"
                + (f" ({skipped} coins encumbered by open offers)"
                   if skipped else ""))
        return selected, total

    def _relay_broadcast_strict(self, rpc, bundle_bytes: bytes, network: str) -> str:
        """_relay_submit, returning the verified bundle txid."""
        return self._relay_submit(rpc, bundle_bytes, network)["txid"]

    def _relay_submit(self, rpc, bundle_bytes: bytes, network: str) -> dict:
        """Broadcast with strict local/relay/peer txid identity.

        The bundle txid is deterministically sha256 of its serialized
        bytes — computed locally and required to equal BOTH the relay's
        expected_txid and the peer mempool ack txid. RelayRefused means
        the bundle provably went nowhere. Everything else after the send
        starts — a lost answer, a peer's FAILED, a missing or different
        txid — is BroadcastUnknown: never retry; the caller ledgers
        approved-submit-unknown and consumes velocity fail-closed.
        """
        local_txid = hashlib.sha256(bundle_bytes).hexdigest()
        prev, self._in_flight = self._in_flight, local_txid
        try:
            res = rpc.broadcast(bundle_bytes.hex(), network)
        except chia_relay.RelayRefused:
            self._in_flight = prev
            raise
        except Exception as e:
            raise chia_relay.BroadcastUnknown(
                local_txid,
                f"no usable answer from the relay: {e} — bundle "
                f"{local_txid[:16]}… may have been broadcast, do not "
                "retry") from e
        if not isinstance(res, dict):
            raise chia_relay.BroadcastUnknown(
                local_txid, f"relay broadcast returned {res!r} — fate "
                "unknown, do not retry")
        # status is an int (3 = FAILED) and status_name its string form.
        if res.get("status_name") == "FAILED" or res.get("status") == 3:
            # One peer's mempool verdict, from a node nobody vouches for: it
            # may have passed the bundle on. Not proof that nothing moved.
            raise chia_relay.BroadcastUnknown(
                local_txid,
                f"relay broadcast FAILED: {res.get('error', res)!r} — a peer "
                "rejected the bundle, but it had already left; check the "
                "coin on-chain before re-requesting")
        expected_txid = res.get("expected_txid")
        if not expected_txid:
            raise chia_relay.BroadcastUnknown(
                local_txid,
                "relay broadcast returned no expected_txid (contract "
                "violation; bundle identity unverified) — fate unknown, do "
                "not retry")
        if expected_txid != local_txid:
            raise chia_relay.BroadcastUnknown(
                local_txid,
                f"relay expected_txid {expected_txid!r} != locally computed "
                f"bundle txid {local_txid[:16]}… — fate unknown, do not retry")
        txid = res.get("txid")
        if not txid:
            raise chia_relay.BroadcastUnknown(
                local_txid,
                "relay broadcast returned no txid (contract violation; "
                "bundle identity unverified) — fate unknown, do not retry")
        if txid != local_txid:
            raise chia_relay.BroadcastUnknown(
                local_txid,
                f"relay peer-ack txid {txid!r} != locally computed bundle "
                f"txid {local_txid[:16]}… — fate unknown, do not retry")
        return res

    # -- native make / take / cancel (approved execution) --

    def _execute_offer_make_native(self, params: dict) -> dict:
        """Create an approved native-XCH offer (off-chain — no broadcast).

        Guards, leg re-validation (all-native or refuse), fresh relay
        coin scan, local build+sign via chia_offer, atomic mode-600
        storage of the offer record. Returns {"submitted": False,
        "offer_id", "offer"} — nothing left the machine, so velocity
        counts the encumbered legs and the ledger records the offer_id.
        """
        from spellbook import chia_offer, chia_relay
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        offered = _validate_offer_legs(params["offered"], "offered")
        requested = _validate_offer_legs(params["requested"], "requested")
        if any(a != "native" for a, _ in offered + requested):
            raise chia_relay.RelayError(
                "native offer path is XCH-only — non-native legs go through Sage")
        fee = params.get("fee_mojos", 0)
        receive_ph = bytes.fromhex(params["_receive_ph"])
        (rpc, network, master_sk, unspent, index_for_ph,
         puzzle_hashes) = self._native_relay_coins(chain)
        if receive_ph.hex() not in index_for_ph:
            # Belt and braces for S2: the approved intent must pay us.
            raise chia_relay.RelayError(
                "approved receive puzzle hash is not ours — refusing")
        need = sum(m for _, m in offered) + fee
        # Coins committed to other open offers are encumbered — a coin
        # can back only one open offer at a time.
        inputs, _total = self._native_select(
            unspent, index_for_ph, need,
            exclude=self._open_offer_coin_ids())
        change_ph = bytes.fromhex(puzzle_hashes[0])
        built = chia_offer.make_offer(
            master_sk, network,
            offered=[("native", m) for _, m in offered],
            requested=[chia_offer.RequestedPayment("native", receive_ph, m)
                       for _, m in requested],
            xch_inputs=inputs,
            change_ph=change_ph,
            fee=fee,
        )
        self._offer_store({
            "offer_id": built.offer_id,
            "offer": built.offer_str,
            "bundle_hex": built.bundle_bytes.hex(),
            "maker_coins": built.maker_coins,
            "offered": [[a, m] for a, m in built.offered],
            "requested": [[a, m] for a, m in built.requested],
            "nonce": built.nonce.hex(),
            "status": "open",
            "chain": chain,
            "network": network,
            "transport": "native",
            "created_at": time.time(),
        })
        return {"submitted": False, "offer_id": built.offer_id,
                "offer": built.offer_str,
                "note": f"native XCH offer {built.offer_id[:16]}… created "
                        f"off-chain (stored open; nothing broadcast)"}

    def _execute_offer_take_native(self, params: dict) -> dict:
        """Take an approved native-XCH offer (on-chain spend of our side).

        Re-parses the offer (the string is immutable — belt-and-braces),
        re-verifies terms against the approval, rechecks unspent inputs
        via the relay, builds and signs our side locally, completes
        settlement, and broadcasts with strict txid identity. Raises
        chia_relay.RelayError on any failure and BroadcastUnknown when
        the take may have broadcast but identity could not be verified
        (never retry, never reuse).
        """
        from spellbook import chia_offer, chia_relay
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        try:
            parsed = chia_offer.parse_offer(params["offer"])
            legs = chia_offer.summarize_offer(parsed)
        except chia_offer.OfferError as e:
            raise chia_relay.RelayError(
                f"offer failed native parse: {e}") from e
        give = legs["requested"]  # what we must pay (maker's requested)
        get = legs["offered"]     # what we receive (maker's offered)
        if any(a != "native" for a, _ in give + get):
            raise chia_relay.RelayError(
                "native take path is XCH-only — non-native legs go through Sage")
        want_give = [(it["asset"], it["amount_mojos"])
                     for it in params["_give"]]
        want_get = [(it["asset"], it["amount_mojos"])
                    for it in params["_get"]]
        if give != want_give or get != want_get:
            raise chia_relay.RelayError(
                "offer terms changed since approval — refusing to take")
        fee = params.get("fee_mojos", 0)
        (rpc, network, master_sk, unspent, index_for_ph,
         puzzle_hashes) = self._native_relay_coins(chain)
        need = sum(m for _, m in give) + fee
        # The offer's own maker coins are spent by the offer's spends
        # inside the take bundle, and other open offers encumber their
        # coins too — exclude all of them so the taker side can never
        # re-select the same coin (double-spend inside the bundle).
        inputs, _total = self._native_select(
            unspent, index_for_ph, need,
            exclude=self._open_offer_coin_ids())
        recv_ph = bytes.fromhex(puzzle_hashes[0])
        result = chia_offer.take_offer(
            master_sk, network, parsed,
            xch_inputs=inputs,
            receive=[chia_offer.RequestedPayment(a, recv_ph, m)
                     for a, m in get],
            change_ph=recv_ph,
            fee=fee,
        )
        txid = self._relay_broadcast_strict(rpc, result.bundle_bytes, network)
        if self._offer_load(parsed.offer_id) is not None:
            self._offer_mark(parsed.offer_id, "taken", {"take_txid": txid})
        return {"submitted": True, "tx_hash": txid,
                "give": params["_give"], "get": params["_get"]}

    def _execute_offer_cancel_native(self, params: dict) -> dict:
        """Cancel approved native-XCH offer(s) (on-chain coin spends).

        Each offer must be in the local store and open; at least one
        maker coin must still be unspent on the relay (immediate
        recheck). Spends the first live maker coin back to our change
        address and broadcasts with strict txid identity. Raises
        chia_relay.RelayError on any failure and BroadcastUnknown when
        a cancel may have broadcast but identity could not be verified
        (never retry, never reuse).
        """
        from spellbook import chia_offer, chia_relay
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        ids = list(params["offer_ids"])
        fee = params.get("fee_mojos", 0)
        (rpc, network, master_sk, unspent, index_for_ph,
         puzzle_hashes) = self._native_relay_coins(chain)
        unspent_ids = {c.get("coin_id") for c in unspent}
        change_ph = bytes.fromhex(puzzle_hashes[0])
        results = []
        for oid in ids:
            rec = self._offer_load(oid)
            if rec is None:
                raise chia_relay.RelayError(
                    f"offer {oid[:16]}… not in the local offer store — refusing")
            if rec.get("status") != "open":
                raise chia_relay.RelayError(
                    f"offer {oid[:16]}… is not open "
                    f"(status {rec.get('status')!r}) — refusing")
            if rec.get("chain") != chain:
                raise chia_relay.RelayError(
                    f"offer {oid[:16]}… belongs to {rec.get('chain')} — refusing")
            maker_coins = rec.get("maker_coins") or []
            live = [mc for mc in maker_coins
                    if mc.get("asset", "native") == "native"
                    and mc.get("coin_id") in unspent_ids]
            if live:
                mc = live[0]
                idx = index_for_ph.get(mc["puzzle_hash"])
                if idx is None:
                    raise chia_relay.RelayError(
                        "maker coin puzzle hash not in our key set — refusing")
                coin = chia_offer.Coin(bytes.fromhex(mc["parent"]),
                                       bytes.fromhex(mc["puzzle_hash"]),
                                       mc["amount"])
                bundle = chia_offer.cancel_offer(
                    master_sk, network, coin, idx, change_ph, fee=fee)
            else:
                # No live native maker coin: spend a live CAT maker
                # coin instead (single-coin ring back to ourselves,
                # fee from a separate XCH input).  Liveness is checked
                # by coin id — CAT coins are not in the native scan.
                cat_makers = [mc for mc in maker_coins
                              if mc.get("asset", "native") != "native"]
                bundle = None
                if cat_makers:
                    states = self._read_coin_ids(
                        chain, [mc["coin_id"] for mc in cat_makers])
                    live_ids = {c.get("coin_id")
                                for c in states.get("coins") or []
                                if c.get("spent_height") is None}
                    live_cat = [mc for mc in cat_makers
                                if mc["coin_id"] in live_ids]
                    if live_cat:
                        mc = live_cat[0]
                        cat_input = chia_offer.CatInput(
                            asset=mc["asset"],
                            parent_coin_info=bytes.fromhex(mc["parent"]),
                            puzzle_hash=bytes.fromhex(mc["puzzle_hash"]),
                            amount=mc["amount"],
                            index=mc["index"],
                            lineage_parent_name=bytes.fromhex(
                                mc["lineage_parent_name"]),
                            lineage_inner_puzzle_hash=bytes.fromhex(
                                mc["lineage_inner_puzzle_hash"]),
                            lineage_amount=mc["lineage_amount"])
                        fee_inputs = []
                        if fee > 0:
                            fee_inputs = self._native_select(
                                unspent, index_for_ph, fee,
                                exclude=self._open_offer_coin_ids())[0]
                        bundle = chia_offer.cancel_cat_offer(
                            master_sk, network, cat_input, change_ph,
                            xch_inputs=fee_inputs, fee=fee)
                if bundle is None:
                    raise chia_relay.RelayError(
                        f"offer {oid[:16]}… maker coins already spent — "
                        "nothing to cancel")
            txid = self._relay_broadcast_strict(rpc, bundle, network)
            self._offer_mark(oid, "cancelled", {"cancel_txid": txid})
            results.append({"offer_id": oid, "tx_hash": txid})
        out = {"submitted": True, "tx_hash": results[0]["tx_hash"],
               "offer_ids": ids}
        if len(results) > 1:
            out["cancels"] = results
        return out

    # -- native request-time validation (no Sage at request time either) --

    def _rt_offer_make_native(self, p: dict, chain: str, offered: list,
                              requested: list, muse_id: str) -> dict:
        """Queue a native-XCH offer_make intent.

        All-native legs are already validated; the receive address
        decodes to a puzzle hash locally and the funding check reads
        the relay — Sage is never consulted on this path.
        """
        from spellbook import chia_relay, chia_sign
        recv = p.get("receive_address")
        network = chia.NETWORKS[chain]
        prefix = chia.PREFIXES[network]
        if recv is not None and (not isinstance(recv, str)
                                 or not recv.startswith(prefix)):
            return {"ok": False,
                    "error": f"bad receive_address for {chain}: expected a "
                             f"{prefix}… address"}
        if not self._offer_native_route(chain):
            return {"ok": False,
                    "error": "native XCH offers need a configured Chia relay "
                             f"(chia.relay_urls[{network}]) — refusing"}
        try:
            (_rpc, _net, _master, unspent, index_for_ph,
             puzzle_hashes) = self._native_relay_coins(chain)
            # S2: the requested leg pays one of OUR addresses only
            # (default: the primary address); anything else is refused.
            recv, receive_ph = self._resolve_receive_address(
                network, recv, puzzle_hashes, index_for_ph)
            have = sum(int(c.get("amount_mojos", 0)) for c in unspent)
            need = sum(m for _, m in offered) + p.get("fee_mojos", 0)
            if have < need:
                raise chia_relay.RelayError(
                    f"insufficient XCH via relay: have {have} mojos, "
                    f"need {need}")
        except (chia_relay.RelayError, chia_sign.ChiaSignError,
                ValueError) as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "offer_make", "chain": chain,
                  "transport": "native",
                  "offered": [{"asset": a, "amount_mojos": m}
                              for a, m in offered],
                  "requested": [{"asset": a, "amount_mojos": m}
                                for a, m in requested],
                  "fee_mojos": p.get("fee_mojos", 0),
                  "purpose": p.get("purpose", ""),
                  "receive_address": recv,
                  "_receive_ph": receive_ph.hex()}
        if p.get("expires_at_second") is not None:
            params["expires_at_second"] = p["expires_at_second"]
        entries = self._velocity_entries(params)
        return self._run_fund_intent(params, muse_id, entries, "offer_make")

    def _rt_offer_take_native(self, p: dict, chain: str, muse_id: str) -> dict:
        """Queue a native-XCH offer_take intent.

        The offer string decodes locally (exact legs for the policy
        engine and the human — never an opaque string); the funding
        check reads the relay. Falls back to the Sage path only when
        the offer is not native-parseable (e.g. CAT legs).
        """
        from spellbook import chia_offer, chia_relay
        try:
            parsed = chia_offer.parse_offer(p["offer"])
        except chia_offer.OfferError:
            return None  # not native-parseable: caller tries Sage
        try:
            legs = chia_offer.summarize_offer(parsed)
        except chia_offer.OfferError as e:
            # Native-shaped but malformed (e.g. a maker spend that creates
            # no settlement output): a structured refusal, never an
            # exception out of the handler.
            return {"ok": False, "error": f"offer failed native parse: {e}"}
        give = legs["requested"]
        get = legs["offered"]
        if any(a != "native" for a, _ in give + get):
            # Parseable but not native-takeable (e.g. an XCH -> CAT
            # offer): completing a CAT settlement is not implemented on
            # the native path, so this is Sage's, never queued as native.
            return None
        if not self._offer_native_route(chain):
            return {"ok": False,
                    "error": "native XCH offers need a configured Chia relay "
                             f"(chia.relay_urls[{chia.NETWORKS[chain]}]) — refusing"}
        try:
            (_rpc, _net, _master, unspent, _idx,
             _phs) = self._native_relay_coins(chain)
            have = sum(int(c.get("amount_mojos", 0)) for c in unspent)
            need = sum(m for _, m in give) + p.get("fee_mojos", 0)
            if have < need:
                raise chia_relay.RelayError(
                    f"insufficient XCH via relay: have {have} mojos, "
                    f"need {need}")
        except chia_relay.RelayError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "offer_take", "chain": chain,
                  "transport": "native",
                  "offer": p["offer"],
                  "fee_mojos": p.get("fee_mojos", 0),
                  "purpose": p.get("purpose", ""),
                  "_give": [{"asset": a, "amount_mojos": m} for a, m in give],
                  "_get": [{"asset": a, "amount_mojos": m} for a, m in get]}
        entries = self._velocity_entries(params)
        return self._run_fund_intent(params, muse_id, entries, "offer_take")

    def _rt_offer_cancel_native(self, p: dict, chain: str, ids: list,
                                muse_id: str) -> dict:
        """Queue a native-XCH offer_cancel intent.

        Every offer must be ours: present in the local store and open.
        Cancellation always queues for a human — no amount policy.
        """
        offered_all = []
        for oid in ids:
            rec = self._offer_load(oid)
            if rec is None or rec.get("transport") not in ("native", "forge-relay"):
                return None  # not ours: caller tries Sage
            if rec.get("status") != "open":
                return {"ok": False,
                        "error": f"offer {oid[:16]}… is not open "
                                 f"(status {rec.get('status')!r}) — refusing"}
            if rec.get("chain") != chain:
                return {"ok": False,
                        "error": f"offer {oid[:16]}… belongs to "
                                 f"{rec.get('chain')} — refusing"}
            offered_all.append({"offer_id": oid, "offered": [
                {"asset": a, "amount_mojos": m}
                for a, m in rec.get("offered", [])]})
        params = {"intent": "offer_cancel", "chain": chain,
                  "transport": "native",
                  "offer_ids": list(ids),
                  "fee_mojos": p.get("fee_mojos", 0),
                  "purpose": p.get("purpose", ""),
                  "_offered": offered_all}
        canon = json.dumps(params, sort_keys=True).encode()
        qid = str(self.next_qid)
        self.next_qid += 1
        self.queue[qid] = {"params": params, "muse_id": muse_id,
                           "queued_at": time.time()}
        self._save_queue()
        self.ledger.append(muse_id, canon, None, f"queued:{qid}")
        return {"ok": True, "decision": "queued", "queue_id": qid,
                "reason": "offer cancellation always requires human approval"}

    # ---- full Sage wallet surface: mints, DID/option/CAT, coin ops ----

    def _submit_sage_tx(self, rpc, res: dict, t0: float,
                        describe: str) -> dict:
        """Verify a Sage TransactionResponse and return the spend record.

        Extracts the input coin ids from the response's summary, then
        waits for a wallet transaction spending one of them (created after
        t0, the pre-call timestamp). The first matched input coin id is
        the stable ledger reference — Sage's transaction records carry
        height/timestamp, not a bundle hash. Any error here is unknown
        fate (Sage has already submitted), as is no transaction
        appearing: the broadcast happened or it didn't, so it
        is never retried and velocity is consumed fail-closed by the
        caller.
        """
        self._in_flight = ""  # Sage already submitted it
        inputs = [str(i.get("coin_id") or "") for i in
                  ((res or {}).get("summary") or {}).get("inputs") or []]
        inputs = [i for i in inputs if i]
        if not inputs:
            raise chia.SageError(
                f"{describe}: Sage returned a transaction with no inputs "
                "— refusing to report success")
        tx = chia.wait_for_tx_by_inputs(
            rpc, inputs, t0, timeout_s=self._sage_wait_timeout_s())
        return {"submitted": True, "tx_hash": inputs[0],
                "input_coin_ids": inputs,
                "tx_height": tx.get("height"),
                "note": f"{describe} submitted (in wallet tx at height "
                        f"{tx.get('height')})"}

    def _tx_intent_rpc(self, params: dict):
        """Common entry for approved Sage-transaction intents: guards +
        wallet selection. Returns (rpc, fee)."""
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        rpc, _, _ = self._chia_sage_rpc(chain)
        return rpc, params.get("fee_mojos", 0)

    def _execute_nft_mint_via_sage(self, params: dict) -> dict:
        """Mint approved NFTs via Sage RPC (on-chain).

        Re-validates the queued mints at execution; the approved
        did_id must still be a minter DID we own. The mint gate
        (_check_mint_gate) runs before this is reached — execution
        requires the human's separately-opened gate, not just queue
        approval. Returns the TransactionResponse-verified spend record.
        """
        rpc, fee = self._tx_intent_rpc(params)
        mints = params.get("mints") or []
        if not isinstance(mints, list) or not mints:
            raise chia.SageError("nft_mint needs a non-empty mints list")
        for m in mints:
            self._validate_nft_mint(m)
        did_id = params.get("did_id")
        # DidRecord.address is the did:chia:1… address the request names.
        owned = {str(d.get("address") or "") for d in rpc.get_dids()}
        if did_id not in owned:
            raise chia.SageError(
                f"minter DID {str(did_id)[:16]}… is not in this wallet — "
                "refusing")
        t0 = time.time()
        res = rpc.bulk_mint_nfts(list(mints), did_id, fee_mojos=fee,
                                 auto_submit=True)
        out = self._submit_sage_tx(
            rpc, res, t0, f"minted {len(mints)} NFT(s)")
        out["nft_ids"] = res.get("nft_ids", [])
        return out

    # Sage's NftMint descriptor fields — anything else is rejected (S13:
    # unknown shapes never reach the RPC).
    _NFT_MINT_KEYS = {"address", "edition_number", "edition_total",
                      "data_uris", "data_hash", "metadata_uris",
                      "metadata_hash", "license_uris", "license_hash",
                      "royalty_address", "royalty_ten_thousandths"}

    @staticmethod
    def _validate_nft_mint(m: dict) -> None:
        """Fail-closed validation of one NFT mint descriptor."""
        if not isinstance(m, dict):
            raise chia.SageError("each NFT mint must be an object")
        unknown = set(m) - Daemon._NFT_MINT_KEYS
        if unknown:
            raise chia.SageError(
                f"unknown NFT mint fields: {sorted(unknown)}")
        for key in ("data_uris", "metadata_uris", "license_uris"):
            v = m.get(key)
            if v is not None and not isinstance(v, list):
                raise chia.SageError(f"NFT mint {key} must be a list")
        roy = m.get("royalty_ten_thousandths")
        if roy is not None and (
                not isinstance(roy, int) or not 0 <= roy <= 10000):
            raise chia.SageError(
                "royalty_ten_thousandths must be 0-10000")
        if m.get("royalty_address") and not isinstance(
                m["royalty_address"], str):
            raise chia.SageError("royalty_address must be a string")

    def _execute_nft_assign_did_via_sage(self, params: dict) -> dict:
        """Assign approved NFTs to a DID profile via Sage RPC (on-chain).

        Every NFT id must still be in this wallet at execution; the RPC
        takes nft1 bech32 ids, so refs are resolved to launcher ids and
        re-encoded here (chia_sign.address_for_puzzle_hash). did_id None
        unassigns; otherwise it must be a did:chia: id we own.
        """
        rpc, fee = self._tx_intent_rpc(params)
        ids = params.get("nft_ids") or []
        if not isinstance(ids, list) or not all(
                isinstance(i, str) and i for i in ids):
            raise chia.SageError("nft_ids must be a non-empty string list")
        nft1_ids = []
        for i in ids:
            lid = _resolve_nft_launcher(rpc, i)
            if not lid:
                raise chia.SageError(
                    f"NFT {i[:16]}… is not in this wallet — refusing")
            nft1_ids.append(chia_sign.address_for_puzzle_hash(
                bytes.fromhex(lid), "nft"))
        did_id = params.get("did_id")
        if did_id is not None:
            if not (isinstance(did_id, str)
                    and did_id.startswith("did:chia:1")):
                raise chia.SageError(
                    "did_id must be a did:chia:1… address or null")
            # DidRecord.address is the did:chia:1… address form.
            owned_dids = {str(d.get("address") or "")
                          for d in rpc.get_dids()}
            if did_id not in owned_dids:
                raise chia.SageError(
                    f"DID {did_id[:20]}… is not in this wallet — refusing")
        t0 = time.time()
        res = rpc.assign_nfts_to_did(nft1_ids, did_id,
                                     fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0,
            f"assigned {len(ids)} NFT(s) to DID")

    def _execute_did_create_via_sage(self, params: dict) -> dict:
        """Create an approved DID via Sage RPC (on-chain)."""
        rpc, fee = self._tx_intent_rpc(params)
        name = params.get("name")
        if not isinstance(name, str) or not name:
            raise chia.SageError("did_create needs a non-empty name")
        t0 = time.time()
        res = rpc.create_did(name, fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(rpc, res, t0,
                                    f"created DID {name!r}")

    @staticmethod
    def _validated_did_ids(params: dict) -> list:
        """did:chia:1… ids, the wallet's canonical DID form (what
        /get_dids returns as launcher_id and /transfer_dids accepts)."""
        ids = params.get("did_ids") or []
        if not isinstance(ids, list) or not ids or not all(
                isinstance(i, str) and i.startswith("did:chia:1")
                for i in ids):
            raise chia.SageError(
                "did_ids must be a non-empty list of did:chia:1… ids")
        return list(ids)

    @staticmethod
    def _owned_did_ids(rpc) -> set:
        return {str(d.get("launcher_id") or "") for d in rpc.get_dids()}

    @staticmethod
    def _validated_option_ids(params: dict) -> list:
        """option1… ids, the wallet's canonical option form."""
        ids = params.get("option_ids") or []
        if not isinstance(ids, list) or not ids or not all(
                isinstance(i, str) and i.startswith("option1")
                for i in ids):
            raise chia.SageError(
                "option_ids must be a non-empty list of option1… ids")
        return list(ids)

    @staticmethod
    def _owned_option_ids(rpc) -> set:
        # OptionRecord.launcher_id is the canonical option id field.
        return {str(o.get("launcher_id") or "")
                for o in rpc.get_options(offset=0, limit=1000)}

    def _execute_did_transfer_via_sage(self, params: dict) -> dict:
        """Transfer approved DIDs via Sage RPC (on-chain).

        Every DID must still be in this wallet; the destination is the
        exact approved one (re-checked here, not trusted from the queue).
        """
        rpc, fee = self._tx_intent_rpc(params)
        ids = self._validated_did_ids(params)
        dest = params.get("destination")
        if not isinstance(dest, str) or not dest:
            raise chia.SageError("destination must be a non-empty string")
        owned = self._owned_did_ids(rpc)
        for i in ids:
            if i not in owned:
                raise chia.SageError(
                    f"DID {i[:20]}… is not in this wallet — refusing")
        t0 = time.time()
        res = rpc.transfer_dids(ids, dest, fee_mojos=fee,
                                clawback=params.get("clawback_at"),
                                auto_submit=True)
        out = self._submit_sage_tx(
            rpc, res, t0, f"transferred {len(ids)} DID(s) to {dest}")
        out["destination"] = dest
        return out

    def _execute_did_normalize_via_sage(self, params: dict) -> dict:
        """Normalize approved DID coins via Sage RPC (on-chain)."""
        rpc, fee = self._tx_intent_rpc(params)
        ids = self._validated_did_ids(params)
        owned = self._owned_did_ids(rpc)
        for i in ids:
            if i not in owned:
                raise chia.SageError(
                    f"DID {i[:20]}… is not in this wallet — refusing")
        t0 = time.time()
        res = rpc.normalize_dids(ids, fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0, f"normalized {len(ids)} DID(s)")

    def _execute_option_mint_via_sage(self, params: dict) -> dict:
        """Mint an approved option contract via Sage RPC (on-chain).

        The underlying/strike legs are re-validated at execution; both
        assets must be native or 64-hex CAT ids. The mint gate
        (_check_mint_gate) runs before this is reached — execution
        requires the human's separately-opened gate, not just queue
        approval.
        """
        rpc, fee = self._tx_intent_rpc(params)
        for key in ("underlying", "strike"):
            leg = params.get(key) or {}
            aid = leg.get("asset_id")
            amt = leg.get("amount")
            if aid is not None and not _HEX64.fullmatch(str(aid)):
                raise chia.SageError(
                    f"option {key} asset_id must be a 64-hex CAT id")
            if not isinstance(amt, int) or amt <= 0:
                raise chia.SageError(
                    f"option {key} amount must be a positive integer")
        exp = params.get("expiration_seconds")
        if not isinstance(exp, int) or exp <= 0:
            raise chia.SageError(
                "expiration_seconds must be a positive unix timestamp")
        t0 = time.time()
        res = rpc.mint_option(exp, params["underlying"], params["strike"],
                              fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(rpc, res, t0, "minted option contract")

    def _execute_option_transfer_via_sage(self, params: dict) -> dict:
        """Transfer approved options via Sage RPC (on-chain).

        Every option must still be in this wallet; the destination is
        the exact approved one.
        """
        rpc, fee = self._tx_intent_rpc(params)
        ids = self._validated_option_ids(params)
        dest = params.get("destination")
        if not isinstance(dest, str) or not dest:
            raise chia.SageError("destination must be a non-empty string")
        owned = self._owned_option_ids(rpc)
        for i in ids:
            if i not in owned:
                raise chia.SageError(
                    f"option {i[:16]}… is not in this wallet — refusing")
        t0 = time.time()
        res = rpc.transfer_options(ids, dest, fee_mojos=fee,
                                   clawback=params.get("clawback_at"),
                                   auto_submit=True)
        out = self._submit_sage_tx(
            rpc, res, t0, f"transferred {len(ids)} option(s) to {dest}")
        out["destination"] = dest
        return out

    def _execute_option_exercise_via_sage(self, params: dict) -> dict:
        """Exercise approved options via Sage RPC (on-chain).

        The strike legs the human approved are re-read from Sage here and
        must match exactly — an option whose strike no longer reads the
        same is refused (the approved intent is what executes, nothing
        else). A queued intent without strike legs predates this check
        and is refused outright.
        """
        rpc, fee = self._tx_intent_rpc(params)
        ids = self._validated_option_ids(params)
        owned = self._owned_option_ids(rpc)
        for i in ids:
            if i not in owned:
                raise chia.SageError(
                    f"option {i[:16]}… is not in this wallet — refusing")
        want = params.get("_strike")
        if not isinstance(want, list):
            raise chia.SageError(
                "option_exercise intent carries no approved strike legs — "
                "refusing; re-request so the strike is judged by policy")
        now = self._option_strike_legs(rpc, ids)
        if sorted(now) != sorted((it["asset"], it["amount_mojos"])
                                 for it in want):
            raise chia.SageError(
                "option strike changed since approval — refusing to "
                "exercise")
        t0 = time.time()
        res = rpc.exercise_options(ids, fee_mojos=fee,
                                   auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0, f"exercised {len(ids)} option(s)")

    def _execute_cat_issue_via_sage(self, params: dict) -> dict:
        """Issue an approved CAT via Sage RPC (on-chain).

        This is token issuance. The six-gate rule is enforced by
        _check_mint_gate before this is reached: queue approval alone
        never authorizes issuance — the human must separately open the
        mint gate (mint_gate.json) with all six attestations. The daemon
        records the name, ticker, and amount in the ledger for the
        human to see.
        """
        rpc, fee = self._tx_intent_rpc(params)
        name = params.get("name")
        ticker = params.get("ticker")
        amount = params.get("amount_mojos")
        if not isinstance(name, str) or not name:
            raise chia.SageError("cat_issue needs a non-empty name")
        if not isinstance(ticker, str) or not ticker:
            raise chia.SageError("cat_issue needs a non-empty ticker")
        if not isinstance(amount, int) or amount <= 0:
            raise chia.SageError("amount_mojos must be a positive integer")
        t0 = time.time()
        res = rpc.issue_cat(name, ticker, amount,
                            revocable=bool(params.get("revocable", False)),
                            fee_mojos=fee, auto_submit=True)
        out = self._submit_sage_tx(
            rpc, res, t0,
            f"issued CAT {ticker} ({amount} mojos)")
        out["name"] = name
        out["ticker"] = ticker
        return out

    def _execute_clawback_finalize_via_sage(self, params: dict) -> dict:
        """Finalize an approved clawback via Sage RPC (on-chain)."""
        rpc, fee = self._tx_intent_rpc(params)
        ids = params.get("coin_ids") or []
        if not isinstance(ids, list) or not all(
                isinstance(i, str) and i for i in ids):
            raise chia.SageError("coin_ids must be a non-empty string list")
        t0 = time.time()
        res = rpc.finalize_clawback(list(ids), fee_mojos=fee,
                                    auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0, f"finalized clawback of {len(ids)} coin(s)")

    def _execute_coin_combine_via_sage(self, params: dict) -> dict:
        """Combine approved coins via Sage RPC (on-chain)."""
        rpc, fee = self._tx_intent_rpc(params)
        ids = self._validated_coin_ids(params)
        t0 = time.time()
        res = rpc.combine(list(ids), fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0, f"combined {len(ids)} coin(s)")

    def _execute_coin_split_via_sage(self, params: dict) -> dict:
        """Split approved coins via Sage RPC (on-chain)."""
        rpc, fee = self._tx_intent_rpc(params)
        ids = self._validated_coin_ids(params)
        n = params.get("output_count")
        if not isinstance(n, int) or n < 2:
            raise chia.SageError("output_count must be an integer >= 2")
        t0 = time.time()
        res = rpc.split(list(ids), n, fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0, f"split {len(ids)} coin(s) into {n}")

    def _execute_coin_autocombine_via_sage(self, params: dict) -> dict:
        """Auto-combine approved small coins via Sage RPC (on-chain)."""
        rpc, fee = self._tx_intent_rpc(params)
        asset = params.get("asset", "native")
        max_coins = params.get("max_coins")
        if asset not in ("native",) and not _HEX64.fullmatch(
                str(asset or "")):
            raise chia.SageError(
                "coin_autocombine asset must be 'native' or a 64-hex CAT id")
        if not isinstance(max_coins, int) or max_coins < 2:
            raise chia.SageError("max_coins must be an integer >= 2")
        t0 = time.time()
        if asset == "native":
            res = rpc.auto_combine_xch(
                max_coins,
                max_coin_amount=params.get("max_coin_amount"),
                fee_mojos=fee, auto_submit=True)
        else:
            res = rpc.auto_combine_cat(
                str(asset).lower(), max_coins,
                max_coin_amount=params.get("max_coin_amount"),
                fee_mojos=fee, auto_submit=True)
        return self._submit_sage_tx(
            rpc, res, t0, f"auto-combined {asset} coins")

    @staticmethod
    def _validated_coin_ids(params: dict) -> list:
        ids = params.get("coin_ids") or []
        if not isinstance(ids, list) or not ids or not all(
                isinstance(i, str) and _HEX64.fullmatch(i) for i in ids):
            raise chia.SageError(
                "coin_ids must be a non-empty list of 64-hex coin ids")
        return [i.lower() for i in ids]

    def _execute_bulk_send_via_sage(self, params: dict) -> dict:
        """Bulk-send an approved batch via Sage RPC (on-chain).

        Re-validates every address and the exact amount at execution —
        the queue entry is never trusted blindly.
        """
        rpc, fee = self._tx_intent_rpc(params)
        kind, ref = chia_asset_kind(params.get("asset", "native"))
        if kind == "nft":
            raise chia.SageError("bulk_send does not support NFT assets")
        addrs = params.get("addresses") or []
        amount = params.get("amount_mojos")
        if not isinstance(addrs, list) or not addrs or not all(
                isinstance(a, str) and a for a in addrs):
            raise chia.SageError(
                "addresses must be a non-empty list of address strings")
        if not isinstance(amount, int) or amount <= 0:
            raise chia.SageError("amount_mojos must be a positive integer")
        memos = params.get("memos") or []
        if not isinstance(memos, list):
            raise chia.SageError("memos must be a list")
        t0 = time.time()
        if kind == "native":
            res = rpc.bulk_send_xch(list(addrs), amount, fee_mojos=fee,
                                    memos=memos, auto_submit=True)
        else:
            res = rpc.bulk_send_cat(ref, list(addrs), amount,
                                    fee_mojos=fee, memos=memos,
                                    auto_submit=True)
        out = self._submit_sage_tx(
            rpc, res, t0,
            f"bulk-sent {amount} mojos to {len(addrs)} address(es)")
        out["addresses"] = list(addrs)
        return out

    def _execute_multi_send_via_sage(self, params: dict) -> dict:
        """Multi-send approved mixed-asset payments via Sage RPC (on-chain).

        Every payment's asset/address/amount is re-validated at
        execution against the queued intent.
        """
        rpc, fee = self._tx_intent_rpc(params)
        pays = params.get("payments") or []
        if not isinstance(pays, list) or not pays:
            raise chia.SageError("payments must be a non-empty list")
        norm = []
        for pay in pays:
            if not isinstance(pay, dict):
                raise chia.SageError("each payment must be an object")
            aid = pay.get("asset_id")
            amt = pay.get("amount")
            addr = pay.get("address")
            if aid is not None and not _HEX64.fullmatch(str(aid)):
                raise chia.SageError(f"bad payment asset_id {aid!r}")
            if not isinstance(amt, int) or amt <= 0:
                raise chia.SageError(
                    "each payment amount must be a positive integer")
            if not isinstance(addr, str) or not addr:
                raise chia.SageError(
                    "each payment needs a non-empty address")
            memos = pay.get("memos") or []
            if not isinstance(memos, list):
                raise chia.SageError("payment memos must be a list")
            norm.append({"asset_id": str(aid).lower() if aid else None,
                         "address": addr, "amount": amt, "memos": memos})
        t0 = time.time()
        res = rpc.multi_send(norm, fee_mojos=fee, auto_submit=True)
        out = self._submit_sage_tx(
            rpc, res, t0, f"multi-sent {len(norm)} payment(s)")
        out["payments"] = norm
        return out

    def _execute_message_sign_via_sage(self, params: dict) -> dict:
        """Sign an approved message via Sage RPC (off-chain).

        No funds move, but the signature is a capability: the message
        and the signing identity are exactly what the human approved,
        verified here before signing. Returns the signature — never the
        key. Nothing is broadcast, so submitted=False and no velocity is
        recorded.
        """
        chain = params["chain"]
        self._chia_offer_guards(params, chain)
        rpc, _, _ = self._chia_sage_rpc(chain)
        message = params.get("message")
        if not isinstance(message, str) or not message:
            raise chia.SageError("message_sign needs a non-empty message")
        addr = params.get("address")
        pkey = params.get("public_key")
        if addr and pkey:
            raise chia.SageError(
                "message_sign takes address OR public_key, not both")
        if addr:
            res = rpc.sign_message_by_address(addr, message)
            who = addr
        elif pkey:
            res = rpc.sign_message_with_public_key(pkey, message)
            who = pkey
        else:
            raise chia.SageError(
                "message_sign needs address or public_key")
        sig = (res or {}).get("signature")
        if not sig:
            raise chia.SageError("Sage returned no signature")
        return {"submitted": False, "signature": sig, "signed_by": who,
                "note": f"signed message as {who[:24]}…"}

    def _execute_message_sign(self, params: dict) -> dict:
        """Single dispatch point for off-chain message signing (SPEC §10).

        Chain family decides the signer: Chia signs via Sage RPC (the only
        path that touches a live wallet), EVM and Solana sign locally with
        the daemon's own derived keys. The request-time chain/sign_type
        gating is the first layer; membership checks here are the second.
        Nothing is broadcast: every path returns submitted=False and no
        velocity is recorded. Raises on any failure — a refused signature
        records nothing.
        """
        chain = params.get("chain", "")
        if chain in chia.NETWORKS:
            return self._execute_message_sign_via_sage(params)
        if chain in solana_mod.NETWORKS:
            return self._execute_message_sign_solana(params)
        if chain in evm.CHAINS:
            return self._execute_message_sign_evm(params)
        return {"submitted": False,
                "note": f"message signing not configured for {chain!r}"}

    @staticmethod
    def _verify_sign_identity_evm(params: dict, priv: bytes,
                                  addr: str) -> str:
        """Re-verify the approved signing identity against the daemon's key.

        The human approved a specific identity; execution refuses unless the
        requested address (case-insensitive) or public key (uncompressed
        secp256k1 hex, 04 prefix optional, 0x prefix optional) matches the
        key being signed with. Returns the canonical identity string.
        """
        req_addr = params.get("address")
        req_pk = params.get("public_key")
        if req_addr and req_pk:
            raise evm.EvmError(
                "message_sign takes address OR public_key, not both")
        if req_addr:
            if not isinstance(req_addr, str) or req_addr.lower() != addr.lower():
                raise evm.EvmError(
                    "requested signing address does not match the daemon's "
                    "EVM key for this chain — refusing")
            return addr
        if req_pk:
            if not isinstance(req_pk, str):
                raise evm.EvmError("public_key must be a string")
            norm = req_pk.lower().removeprefix("0x")
            if len(norm) == 128:  # 04 prefix omitted
                norm = "04" + norm
            derived = spellsign.secp256k1_pubkey_uncompressed_hex(priv)
            if norm != derived:
                raise evm.EvmError(
                    "requested signing public key does not match the "
                    "daemon's EVM key for this chain — refusing")
            return addr
        raise evm.EvmError("message_sign needs address or public_key")

    @staticmethod
    def _checked_typed_data(chain: str, message: str) -> dict:
        """The envelope, if the daemon would sign it on this chain: it
        encodes, signs its own chainId and contract, and names this chain.
        Raises evm.EvmError. Run at request, on the card and at execution."""
        try:
            typed = spellsign.parse_typed_data(message)
            spellsign.eip712_digest(typed)
        except ValueError as e:
            raise evm.EvmError(f"bad typed_data envelope: {e}")
        got, want = typed["domain"]["chainId"], evm.CHAINS[chain]["chain_id"]
        if got != want:
            raise evm.EvmError(
                f"typed_data domain chainId {got} does not match signing "
                f"chain {chain} — refusing")
        return typed

    def _typed_data_card(self, chain: str, message) -> dict:
        """The decoded signature request for the human: only what is signed."""
        try:
            typed = self._checked_typed_data(chain, message)
        except (evm.EvmError, KeyError) as e:
            return {"refused": f"{e}; approving this will fail"}
        return {"warning": spellsign.typed_data_warning(typed),
                "primary_type": typed["primaryType"],
                "domain": typed["domain"],
                "fields": [{"field": path, "type": t, "value": v}
                           for path, t, v in spellsign.eip712_fields(typed)]}

    def _execute_message_sign_evm(self, params: dict) -> dict:
        """Sign an approved message with the daemon's EVM key (off-chain).

        sign_type is personal (EIP-191) or typed_data (EIP-712). The
        preimage/digest is built from the approved message inside sign.py
        (P1) — never from caller-supplied raw bytes. For typed_data the
        envelope's domain.chainId must equal the signing chain's id, or the
        signature is refused: the human approved signing for THIS chain.
        """
        chain = params["chain"]
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        sign_type = params.get("sign_type", "plain")
        if sign_type not in ("personal", "typed_data"):
            raise evm.EvmError(
                f"sign_type {sign_type!r} not supported for EVM chains")
        priv, addr = self._evm_key(chain)
        who = self._verify_sign_identity_evm(params, priv, addr)
        message = params.get("message")
        if not isinstance(message, str) or not message:
            raise evm.EvmError("message_sign needs a non-empty message")
        if sign_type == "personal":
            sig65 = spellsign.evm_personal_sign(priv, message)
        else:
            typed = self._checked_typed_data(chain, message)
            sig65 = spellsign.evm_sign_typed_data(priv, typed)
        return {"submitted": False, "signature": "0x" + sig65.hex(),
                "signed_by": who, "sign_type": sign_type,
                "note": f"signed {sign_type} message as {who[:10]}…"}

    @staticmethod
    def _verify_sign_identity_solana(params: dict, kp) -> str:
        """Re-verify the approved signing identity against the keypair.

        The human approved a specific identity; execution refuses unless the
        requested address equals the keypair's address, or the requested
        public key (base58 or hex) equals the keypair's public key.
        """
        req_addr = params.get("address")
        req_pk = params.get("public_key")
        if req_addr and req_pk:
            raise solana_mod.SolanaError(
                "message_sign takes address OR public_key, not both")
        expected = solana_mod.address_of_keypair(kp)
        if req_addr:
            if not isinstance(req_addr, str) or req_addr != expected:
                raise solana_mod.SolanaError(
                    "requested signing address does not match the daemon's "
                    "Solana keypair for this chain — refusing")
            return expected
        if req_pk:
            if not isinstance(req_pk, str):
                raise solana_mod.SolanaError("public_key must be a string")
            pub32 = solana_mod.pubkey_bytes(kp)
            if req_pk != solana_mod.b58encode(pub32) \
                    and req_pk.lower() != pub32.hex():
                raise solana_mod.SolanaError(
                    "requested signing public key does not match the "
                    "daemon's Solana keypair for this chain — refusing")
            return expected
        raise solana_mod.SolanaError("message_sign needs address or public_key")

    def _execute_message_sign_solana(self, params: dict) -> dict:
        """Sign an approved message with the daemon's Solana keypair.

        Solana plain messages have no envelope: the 64-byte ed25519
        signature covers the raw UTF-8 message bytes (base58 in the
        response). The signing identity is re-verified before signing.
        """
        chain = params["chain"]
        if chain not in solana_mod.NETWORKS:
            raise solana_mod.SolanaError(f"unknown Solana chain: {chain!r}")
        if params.get("sign_type", "plain") != "plain":
            raise solana_mod.SolanaError(
                f"sign_type {params.get('sign_type')!r} not supported for "
                "Solana chains")
        kp = self._solana_keypair(chain)
        who = self._verify_sign_identity_solana(params, kp)
        message = params.get("message")
        if not isinstance(message, str) or not message:
            raise solana_mod.SolanaError(
                "message_sign needs a non-empty message")
        sig64 = spellsign.solana_sign_message(kp, message.encode("utf-8"))
        return {"submitted": False,
                "signature": solana_mod.b58encode(sig64),
                "signed_by": who, "sign_type": "plain",
                "note": f"signed message as {who[:10]}…"}

    def _wait_pending_tx(self, rpc, tx_id: str, timeout_s: int) -> bool:
        """True when tx_id shows up in Sage's pending transactions."""
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            try:
                pending = rpc.get_pending_transactions()
            except chia.SageError:
                pending = []  # a failed read is "not seen yet"
            for tx in pending:
                if str(tx.get("transaction_id") or tx.get("id")) == tx_id:
                    return True
            time.sleep(5)
        return False

    def _sage_wait_timeout_s(self) -> int:
        """Seconds to wait for the outgoing transaction to appear in
        Sage's /get_transactions after a send. Configurable via
        ``chia.sage_wait_timeout_s`` (default 180). After the window the
        spend is recorded as approved-submit-unknown — never retried."""
        try:
            return int(self.chia_cfg.get("sage_wait_timeout_s", 180))
        except (TypeError, ValueError):
            return 180

    def _execute_chia_spend_via_sage(self, params: dict) -> dict:
        """Build, sign, and submit an approved XCH transfer via Sage RPC.

        Flow: switch Sage to the right network, log in by the locally
        derived fingerprint (the key was provisioned once by `spellbook
        sage-provision`; a missing key fails closed), send via
        /send_xch with auto_submit, then confirm the outgoing transaction
        appears in /get_transactions paying our destination our amount.

        Returns {"submitted": True, "tx_hash": <created coin id>, ...} where
        the coin id is the stable ledger reference (Sage's transaction
        records carry height/timestamp, not a bundle hash). Raises
        chia.SageError on any failure — a spend that never left the machine
        records nothing and consumes no velocity.
        """
        kind, ref = chia_asset_kind(params.get("asset", "native"))
        if kind == "cat":
            return self._execute_chia_cat_spend_via_sage(params, ref)
        if kind == "nft":
            return self._execute_chia_nft_spend_via_sage(params, ref)
        chain = params["chain"]
        network, dest, amount = self._chia_sage_guards(params, chain)
        rpc, _, sender = self._chia_sage_rpc(chain)
        fee = int(self.chia_cfg.get("fee_mojos", 0))
        bal = chia.amount_to_int(rpc.sync_status()["selectable_balance"])
        if bal < amount + fee:
            raise chia.SageError(
                f"insufficient selectable balance: have {bal} mojos, "
                f"need {amount + fee}")
        t0 = time.time()
        rpc.send_xch(dest, amount, fee,
                     memos=[str(params.get("purpose", ""))[:64]])
        self._in_flight = ""  # submitted; its coin id is not known yet
        # The approved intent, re-checked against the on-wallet transaction
        # record: destination and amount must match what was approved.
        tx = chia.wait_for_outgoing(rpc, dest, amount, t0,
                                    timeout_s=self._sage_wait_timeout_s())
        coin_id = None
        for coin in tx.get("created", []):
            if ((coin.get("address") or "").lower() == dest.lower()
                    and chia.amount_to_int(coin.get("amount")) == amount):
                coin_id = coin.get("coin_id")
                break
        if not coin_id:
            raise chia.SageError(
                "outgoing transaction found but no created coin matches the "
                "approved destination+amount — refusing to report success")
        return {"submitted": True, "tx_hash": coin_id,
                "coin_id": coin_id, "from": sender,
                "tx_height": tx.get("height")}

    def rt_request_spend(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        amounts = fields & AMOUNT_FIELDS
        if (not fields.issubset(SPEND_FIELDS | AMOUNT_FIELDS)
                or "chain" not in p or len(amounts) != 1):
            return {"ok": False, "error": "schema violation: v1 is plain transfers only"}
        # Solana network-mismatch is a hard error at request time: a
        # devnet-configured daemon asked to touch mainnet-beta (or vice
        # versa) refuses before any policy evaluation or queueing. The
        # execute-time check in _execute_solana_spend is the second layer
        # (it also guards the queue-approve path if config changed
        # between queueing and approval).
        if p["chain"] in solana_mod.NETWORKS:
            try:
                active = self._active_solana_chain()
            except solana_mod.SolanaError as e:
                return {"ok": False, "error": str(e)}
            if p["chain"] != active:
                return {"ok": False, "error":
                        f"network mismatch: daemon is configured for {active}, "
                        f"refusing {p['chain']}"}
        amount = p.get("amount_mojos", p.get("amount_wei", p.get("amount_lamports")))
        if not isinstance(amount, int) or amount <= 0:
            return {"ok": False, "error": "amount must be a positive integer in base units"}
        # Note: contract-call-shaped requests never reach here — "calldata"/"data"
        # are not in the v1 schema, so they fail the subset check above (S13).
        asset = p.get("asset", "native")
        if p["chain"] in chia.NETWORKS:
            # Chia asset model (SPEC §3b): the asset field is a routing signal.
            # Malformed assets fail closed here; NFT transfers carry amount 1
            # (the NFT is a singleton — anything else is schema misuse).
            try:
                kind, _ = chia_asset_kind(asset)
            except chia.SageError as e:
                return {"ok": False, "error": str(e)}
            if kind == "nft" and p.get("amount_mojos") != 1:
                return {"ok": False, "error":
                        "NFT transfer amount must be 1 (singleton asset)"}
        else:
            # EVM/Solana executors send the native coin only: the label
            # policy judges must be that coin, keyed one way (S-09).
            try:
                asset = _plain_transfer_asset(p["chain"], asset)
            except ValueError as e:
                return {"ok": False, "error": str(e)}
        d = evaluate(self.policy, p["chain"], asset,
                     amount, p.get("destination", ""),
                     self.spent_last_24h(p["chain"], asset))
        canon = json.dumps(p, sort_keys=True).encode()
        if d.verdict == "queued":
            qid = str(self.next_qid); self.next_qid += 1
            self.queue[qid] = {"params": p, "muse_id": muse_id,
                               "queued_at": time.time()}
            self._save_queue()
            self.ledger.append(muse_id, canon, None, f"queued:{qid}")
            return {"ok": True, "decision": "queued", "queue_id": qid,
                    "reason": d.reason}
        if d.verdict == "denied":
            self.ledger.append(muse_id, canon, None, "denied:" + d.reason)
            return {"ok": True, "decision": "denied", "reason": d.reason}
        # Pre-execution intent line: if the process dies between here and the
        # outcome line below, the ledger still records that this spend was
        # executing. The human reconciles by canon_digest before any
        # re-request (a blind retry could double-spend).
        self.ledger.append(muse_id, canon, None, "executing")
        try:
            ex = self._execute_spend(p)
        except (evm.BroadcastUnknown, chia.BroadcastUnknown,
                chia_relay.BroadcastUnknown, solana_mod.BroadcastUnknown) as e:
            # The spend left the machine; its fate is unknown. Ledger the
            # reference as unresolved and consume velocity fail-closed
            # (assume it lands — a cap that undercounts is a broken cap).
            # The human reconciles the hash on-chain before re-requesting.
            # Solana's BroadcastUnknown carries .signature instead of
            # .tx_hash — check both before the generic .reference.
            ref = (getattr(e, "tx_hash", None) or getattr(e, "signature", None)
                   or getattr(e, "reference", None))
            self._record_velocity_entries(p)
            self.ledger.append(muse_id, canon, ref,
                               "approved-submit-unknown:" + str(e))
            return {"ok": True, "decision": "approved-submit-unknown",
                    "tx_hash": ref, "note": str(e)}
        except (evm.EvmError, chia.SageError, chia_relay.RelayError,
                solana_mod.SolanaError, dex_mod.DexError) as e:
            self.ledger.append(muse_id, canon, None,
                               "approved-submit-failed:" + str(e))
            return {"ok": False, "decision": "approved-submit-failed",
                    "error": str(e)}
        self._record_velocity_entries(p)
        if ex["submitted"]:
            self.ledger.append(muse_id, canon, ex["tx_hash"], "approved")
            return {"ok": True, "decision": "approved",
                    "tx_hash": ex["tx_hash"],
                    "block": ex.get("block", ex.get("tx_height", ex.get("slot")))}
        self.ledger.append(muse_id, canon, None, "approved")
        return {"ok": True, "decision": "approved", "note": ex["note"]}

    # ------------------------------------------------------------ DEX intents
    def _validate_dex_swap(self, p: dict) -> dict:
        """Schema + bounds validation for a dex_swap intent. Returns the
        normalized intent or raises evm.EvmError (fail closed)."""
        fields = set(p)
        if not fields.issubset(SWAP_FIELDS) or "intent" not in p:
            raise evm.EvmError(
                "schema violation: unknown dex_swap fields rejected")
        if p.get("intent") != "dex_swap":
            raise evm.EvmError("schema violation: intent != dex_swap")
        chain = p.get("chain")
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        venue = p.get("venue")
        try:
            venue = dex_mod.normalize_venue(venue)
        except dex_mod.DexError as e:
            raise evm.EvmError(f"schema violation: {e}")
        # The recommended-venue list is advisory, not a gate: a venue
        # outside it is queued with a prominent warning, and the human's
        # per-transaction approval is what authorizes the venue. Every
        # agent's human approves their own venues.
        venue_warning = None
        if venue not in self._dex_recommended_set:
            venue_warning = (
                f"venue {venue!r} is not on your recommended venue list "
                f"({', '.join(self.dex_recommended_venues)}). It is not "
                "blocked: approving this swap authorizes the venue for "
                "this transaction. To stop seeing this warning, add it to "
                "dex.recommended_venues in spellbook.json and restart the "
                "daemon.")
        chain_id = evm.CHAINS[chain]["chain_id"]
        if not dex_mod.venue_serves_chain(venue, chain_id):
            raise evm.EvmError(
                f"venue {venue!r} does not serve {chain} "
                f"(chain id {chain_id}) — refusing")
        # Refuse now, not after the human has spent an approval on a swap
        # that can never fetch its quote.
        env_key = dex_mod.VENUE_ENV_KEYS[venue]
        if venue not in dex_mod.VENUES_KEY_OPTIONAL \
                and not os.environ.get(env_key):
            raise evm.EvmError(
                f"venue {venue!r} needs {env_key} in the daemon environment "
                "(it has no server-side key). matcha and cast need no key.")
        # S-20: a venue whose swap contract is not pinned for this chain
        # can never pass the execution-time decode — refuse it now.
        try:
            dex_mod.pinned_contract(chain_id, dex_mod.VENUE_SWAP_TARGET[venue],
                                    self.dex_pin_overrides)
        except dex_mod.DexError as e:
            raise evm.EvmError(f"venue {venue!r}: {e}")
        sell = p.get("sell_token", "")
        buy = p.get("buy_token", "")
        for tok, what in ((sell, "sell_token"), (buy, "buy_token")):
            if tok != dex_mod.NATIVE_SENTINEL and not evm.is_address(tok):
                raise evm.EvmError(f"bad {what} address: {tok!r}")
        if sell.lower() == buy.lower():
            raise evm.EvmError("sell_token == buy_token — refusing")
        for k in ("sell_amount_wei", "min_buy_amount_wei"):
            v = p.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                raise evm.EvmError(f"{k} must be a positive int in base units")
        sl = p.get("max_slippage_bps")
        if isinstance(sl, bool) or not isinstance(sl, int) \
                or not (1 <= sl <= 500):
            raise evm.EvmError("max_slippage_bps must be an int 1..500")
        dl = p.get("deadline_sec")
        if dl is not None and (not isinstance(dl, int) or dl <= 0):
            raise evm.EvmError("deadline_sec must be a positive unix timestamp")
        return {"intent": "dex_swap", "chain": chain, "venue": venue,
                "venue_warning": venue_warning,
                "sell_token": sell, "buy_token": buy,
                "sell_amount_wei": p["sell_amount_wei"],
                "min_buy_amount_wei": p["min_buy_amount_wei"],
                "max_slippage_bps": sl, "purpose": p.get("purpose", ""),
                "deadline_sec": dl,
                "chain_id": chain_id}

    def _validate_dex_lp_add(self, p: dict) -> dict:
        """Schema + bounds validation for a dex_lp_add intent."""
        fields = set(p)
        if not fields.issubset(LP_ADD_FIELDS) or "intent" not in p:
            raise evm.EvmError(
                "schema violation: unknown dex_lp_add fields rejected")
        if p.get("intent") != "dex_lp_add":
            raise evm.EvmError("schema violation: intent != dex_lp_add")
        chain = p.get("chain")
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        protocol = p.get("protocol")
        if protocol not in ("v2", "v3", "v4"):
            raise evm.EvmError(
                f"protocol must be 'v2', 'v3' or 'v4', got {protocol!r}")
        tok_a, tok_b = p.get("token_a", ""), p.get("token_b", "")
        for tok, what in ((tok_a, "token_a"), (tok_b, "token_b")):
            if not evm.is_address(tok):
                raise evm.EvmError(f"bad {what} address: {tok!r}")
        if tok_a.lower() == tok_b.lower():
            raise evm.EvmError("token_a == token_b — refusing")
        fee, tl, tu = p.get("fee"), p.get("tick_lower"), p.get("tick_upper")
        dl = p.get("deadline_sec")
        if dl is not None and (not isinstance(dl, int) or dl <= 0):
            raise evm.EvmError("deadline_sec must be a positive unix timestamp")
        if protocol == "v4":
            return self._validate_dex_lp_add_v4(
                p, chain, tok_a, tok_b, fee, tl, tu, dl)
        # v2/v3: router path, v4-only fields refused. The router is the
        # pinned one for the chain (S-21); a supplied one must match it.
        router = self._lp_pin(chain, protocol, p.get("router"), "router")
        if dex_mod._is_native_token(tok_a) or dex_mod._is_native_token(tok_b):
            raise evm.EvmError(f"{protocol} LP legs are ERC-20s only — wrap "
                               "native first, or use v4 (native currency0)")
        for k in ("position_manager", "permit2", "tick_spacing", "hooks",
                  "liquidity"):
            if p.get(k) is not None:
                raise evm.EvmError(f"{k} is a v4-only field")
        for k in ("amount_a_wei", "amount_b_wei"):
            v = p.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
                raise evm.EvmError(f"{k} must be a positive int in base units")
        for k in ("amount_a_min_wei", "amount_b_min_wei"):
            v = p.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise evm.EvmError(f"{k} must be a non-negative int")
        if p["amount_a_min_wei"] > p["amount_a_wei"] or \
                p["amount_b_min_wei"] > p["amount_b_wei"]:
            raise evm.EvmError("min amounts exceed desired amounts — refusing")
        if protocol == "v3":
            if fee not in (100, 500, 3000, 10000):
                raise evm.EvmError("v3 fee must be one of 100/500/3000/10000")
            if not isinstance(tl, int) or not isinstance(tu, int) or tl >= tu:
                raise evm.EvmError("tick_lower must be < tick_upper")
        elif fee is not None or tl is not None or tu is not None:
            raise evm.EvmError("fee/ticks are v3-only fields")
        return {"intent": "dex_lp_add", "chain": chain,
                "protocol": protocol, "router": router,
                "token_a": tok_a, "token_b": tok_b,
                "amount_a_wei": p["amount_a_wei"],
                "amount_b_wei": p["amount_b_wei"],
                "amount_a_min_wei": p["amount_a_min_wei"],
                "amount_b_min_wei": p["amount_b_min_wei"],
                "fee": fee, "tick_lower": tl, "tick_upper": tu,
                "purpose": p.get("purpose", ""), "deadline_sec": dl,
                "chain_id": evm.CHAINS[chain]["chain_id"]}

    def _validate_dex_lp_add_v4(self, p: dict, chain: str, tok_a: str,
                                tok_b: str, fee, tl, tu, dl) -> dict:
        """v4 branch of dex_lp_add validation.

        amount_a_wei/amount_b_wei are the HARD MAXIMUM spends per token
        (mint's amount0Max/amount1Max); ``liquidity`` is the position
        liquidity to mint, computed off-chain by the agent. Approvals go
        through Permit2 in two exact-amount stages.
        """
        # S-21: PositionManager and Permit2 are the pinned ones for the
        # chain; supplied values must match them (or be omitted).
        posm = self._lp_pin(chain, "v4", p.get("position_manager"),
                            "position_manager")
        permit2 = self._lp_pin(chain, "permit2", p.get("permit2"), "permit2")
        if p.get("router") is not None:
            raise evm.EvmError("router is v2/v3-only — v4 uses "
                               "position_manager")
        for k in ("amount_a_min_wei", "amount_b_min_wei"):
            if p.get(k) not in (None, 0):
                raise evm.EvmError(f"{k} is v2/v3-only — v4 bounds are the "
                                   "max spends amount_a_wei/amount_b_wei")
        for k, tok in (("amount_a_wei", tok_a), ("amount_b_wei", tok_b)):
            v = p.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise evm.EvmError(f"v4 {k} (max spend) must be a "
                                   "non-negative int in base units")
            if v == 0 and tok.lower() != dex_mod.V4_NATIVE_CURRENCY:
                raise evm.EvmError(f"v4 {k} (max spend) must be positive "
                                   "for ERC-20 tokens")
            if v >= 2 ** 128:
                raise evm.EvmError(f"v4 {k} (max spend) exceeds uint128")
        liq = p.get("liquidity")
        if isinstance(liq, bool) or not isinstance(liq, int) or liq <= 0:
            raise evm.EvmError("v4 liquidity must be a positive int "
                               "(position liquidity units)")
        if isinstance(fee, bool) or not isinstance(fee, int) or \
                fee < 0 or fee >= 2 ** 24:
            raise evm.EvmError("v4 fee must be a uint24 "
                               "(0x800000 = dynamic-fee hook)")
        ts = p.get("tick_spacing")
        if isinstance(ts, bool) or not isinstance(ts, int) or ts == 0 or \
                abs(ts) >= 2 ** 23:
            raise evm.EvmError("v4 tick_spacing must be a non-zero int24")
        hooks = p.get("hooks", "")
        if not evm.is_address(hooks):
            raise evm.EvmError(f"bad hooks address: {hooks!r}")
        if hooks.lower() != dex_mod.V4_NATIVE_CURRENCY:
            # First release: hookless pools only. A hook contract is
            # arbitrary code that runs inside the pool lifecycle — allow it
            # only after a reviewed per-hook allowlist exists.
            raise evm.EvmError("v4 hooked pools are not supported in this "
                               "release — hooks must be the zero address")
        if not isinstance(tl, int) or not isinstance(tu, int) or tl >= tu:
            raise evm.EvmError("v4 tick_lower must be < tick_upper")
        if tl % ts != 0 or tu % ts != 0:
            raise evm.EvmError("v4 ticks must align with tick_spacing")
        if tok_a.lower() >= tok_b.lower():
            raise evm.EvmError("v4 requires token_a < token_b (sort order)")
        native_a = tok_a.lower() == dex_mod.V4_NATIVE_CURRENCY
        native_b = tok_b.lower() == dex_mod.V4_NATIVE_CURRENCY
        if native_a and native_b:
            raise evm.EvmError("both tokens native — refusing")
        if native_b:
            # Unreachable given the sort-order check above (0x0 sorts
            # first), but explicit beats implicit for a money path.
            raise evm.EvmError("v4 native currency must be token_a "
                               "(sort order)")
        return {"intent": "dex_lp_add", "chain": chain, "protocol": "v4",
                "position_manager": posm, "permit2": permit2,
                "token_a": tok_a, "token_b": tok_b,
                "amount_a_wei": p["amount_a_wei"],
                "amount_b_wei": p["amount_b_wei"],
                "liquidity": liq, "fee": fee, "tick_spacing": ts,
                "hooks": hooks, "tick_lower": tl, "tick_upper": tu,
                "purpose": p.get("purpose", ""), "deadline_sec": dl,
                "chain_id": evm.CHAINS[chain]["chain_id"]}

    def rt_dex_swap(self, p: dict, muse_id: str) -> dict:
        """Queue/approve/deny/execute path for a bounded swap intent."""
        intent = self._validate_dex_swap(p)
        # One key for policy and velocity (S-21): dex_asset_key.
        entries = [(intent["chain"], dex_mod.dex_asset_key(
            intent["sell_token"]), intent["sell_amount_wei"])]
        return self._run_fund_intent(intent, muse_id, entries, "dex_swap")

    def rt_dex_lp_add(self, p: dict, muse_id: str) -> dict:
        """Queue/approve/deny/execute path for a bounded LP-add intent."""
        intent = self._validate_dex_lp_add(p)
        # Both legs, native included, under the same keys velocity
        # records them by (S-21): the zero address is "native".
        entries = [(intent["chain"], dex_mod.dex_asset_key(intent["token_a"]),
                    intent["amount_a_wei"]),
                   (intent["chain"], dex_mod.dex_asset_key(intent["token_b"]),
                    intent["amount_b_wei"])]
        return self._run_fund_intent(intent, muse_id, entries, "dex_lp_add")

    def _validate_dex_lp_remove(self, p: dict) -> dict:
        """Schema + bounds validation for a dex_lp_remove intent.

        v2 burns LP (pair) tokens via the router; v3 decreases via the NPM
        multicall(decrease, collect); v4 decreases via PositionManager
        modifyLiquidities (burn_nft retires the NFT on full exits).
        """
        fields = set(p)
        if not fields.issubset(LP_REMOVE_FIELDS) or "intent" not in p:
            raise evm.EvmError(
                "schema violation: unknown dex_lp_remove fields rejected")
        if p.get("intent") != "dex_lp_remove":
            raise evm.EvmError("schema violation: intent != dex_lp_remove")
        chain = p.get("chain")
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        protocol = p.get("protocol")
        if protocol not in ("v2", "v3", "v4"):
            raise evm.EvmError(
                f"protocol must be 'v2', 'v3' or 'v4', got {protocol!r}")
        tok_a, tok_b = p.get("token_a", ""), p.get("token_b", "")
        for tok, what in ((tok_a, "token_a"), (tok_b, "token_b")):
            if not evm.is_address(tok):
                raise evm.EvmError(f"bad {what} address: {tok!r}")
        if tok_a.lower() == tok_b.lower():
            raise evm.EvmError("token_a == token_b — refusing")
        liq = p.get("liquidity")
        if isinstance(liq, bool) or not isinstance(liq, int) or liq <= 0:
            raise evm.EvmError("liquidity must be a positive int (LP tokens "
                               "for v2, liquidity units for v3/v4)")
        for k in ("amount_a_min_wei", "amount_b_min_wei"):
            v = p.get(k)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise evm.EvmError(f"{k} must be a non-negative int")
        dl = p.get("deadline_sec")
        if dl is not None and (not isinstance(dl, int) or dl <= 0):
            raise evm.EvmError("deadline_sec must be a positive unix timestamp")
        burn = p.get("burn_nft", False)
        if not isinstance(burn, bool):
            raise evm.EvmError("burn_nft must be a bool")
        out = {"intent": "dex_lp_remove", "chain": chain, "protocol": protocol,
               "token_a": tok_a, "token_b": tok_b, "liquidity": liq,
               "amount_a_min_wei": p["amount_a_min_wei"],
               "amount_b_min_wei": p["amount_b_min_wei"],
               "burn_nft": burn, "purpose": p.get("purpose", ""),
               "deadline_sec": dl,
               "chain_id": evm.CHAINS[chain]["chain_id"]}
        if protocol == "v4":
            posm = self._lp_pin(chain, "v4", p.get("position_manager"),
                                "position_manager")
            if p.get("router") is not None:
                raise evm.EvmError("router is v2/v3-only — v4 uses "
                                   "position_manager")
            if p.get("pair") is not None:
                raise evm.EvmError("pair is v2-only")
            if p.get("token_id") is None:
                raise evm.EvmError("v4 remove needs the position token_id")
            out["position_manager"] = posm
        else:
            router = self._lp_pin(chain, protocol, p.get("router"), "router")
            if p.get("position_manager") is not None:
                raise evm.EvmError("position_manager is v4-only")
            out["router"] = router
            if protocol == "v2":
                pair = p.get("pair", "")
                if not evm.is_address(pair):
                    raise evm.EvmError(
                        f"bad pair (LP token) address: {pair!r}")
                if p.get("token_id") is not None:
                    raise evm.EvmError("token_id is v3/v4-only")
                out["pair"] = pair
            else:  # v3
                if p.get("pair") is not None:
                    raise evm.EvmError("pair is v2-only")
                if p.get("token_id") is None:
                    raise evm.EvmError("v3 remove needs the position token_id")
            if burn:
                raise evm.EvmError("burn_nft is v4-only")
        tid = p.get("token_id")
        if tid is not None and (isinstance(tid, bool) or
                                not isinstance(tid, int) or tid <= 0):
            raise evm.EvmError("token_id must be a positive int")
        out["token_id"] = tid
        if protocol in ("v3", "v4") and tok_a.lower() >= tok_b.lower():
            raise evm.EvmError("v3/v4 require token_a < token_b (sort order)")
        return out

    def _validate_dex_lp_claim(self, p: dict) -> dict:
        """Schema + bounds validation for a dex_lp_claim intent.

        v3 collects via the NPM; v4 claims via a zero-liquidity decrease +
        take. v2 has no separate claim — fees live in the LP token, so v2
        is refused with a pointer at remove.
        """
        fields = set(p)
        if not fields.issubset(LP_CLAIM_FIELDS) or "intent" not in p:
            raise evm.EvmError(
                "schema violation: unknown dex_lp_claim fields rejected")
        if p.get("intent") != "dex_lp_claim":
            raise evm.EvmError("schema violation: intent != dex_lp_claim")
        chain = p.get("chain")
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        protocol = p.get("protocol")
        if protocol == "v2":
            raise evm.EvmError(
                "v2 has no separate fee claim — fees are embedded in the "
                "LP token; use dex_lp_remove to realize them")
        if protocol not in ("v3", "v4"):
            raise evm.EvmError(
                f"protocol must be 'v3' or 'v4', got {protocol!r}")
        tok_a, tok_b = p.get("token_a", ""), p.get("token_b", "")
        for tok, what in ((tok_a, "token_a"), (tok_b, "token_b")):
            if not evm.is_address(tok):
                raise evm.EvmError(f"bad {what} address: {tok!r}")
        if tok_a.lower() == tok_b.lower():
            raise evm.EvmError("token_a == token_b — refusing")
        if tok_a.lower() >= tok_b.lower():
            raise evm.EvmError("claim requires token_a < token_b (sort order)")
        tid = p.get("token_id")
        if isinstance(tid, bool) or not isinstance(tid, int) or tid <= 0:
            raise evm.EvmError("token_id must be a positive int")
        dl = p.get("deadline_sec")
        if dl is not None and (not isinstance(dl, int) or dl <= 0):
            raise evm.EvmError("deadline_sec must be a positive unix timestamp")
        out = {"intent": "dex_lp_claim", "chain": chain, "protocol": protocol,
               "token_a": tok_a, "token_b": tok_b, "token_id": tid,
               "purpose": p.get("purpose", ""), "deadline_sec": dl,
               "chain_id": evm.CHAINS[chain]["chain_id"]}
        if protocol == "v4":
            posm = self._lp_pin(chain, "v4", p.get("position_manager"),
                                "position_manager")
            if p.get("router") is not None:
                raise evm.EvmError("router is v3-only — v4 uses "
                                   "position_manager")
            out["position_manager"] = posm
        else:
            router = self._lp_pin(chain, protocol, p.get("router"), "router")
            if p.get("position_manager") is not None:
                raise evm.EvmError("position_manager is v4-only")
            out["router"] = router
        return out

    #: Which pinned role an LP protocol's contract is (S-21).
    _LP_PIN_ROLES = {"v2": dex_mod.PIN_V2_ROUTER,
                     "v3": dex_mod.PIN_V3_POSITION_MANAGER,
                     "v4": dex_mod.PIN_V4_POSITION_MANAGER,
                     "permit2": dex_mod.PIN_PERMIT2}

    def _lp_pin(self, chain: str, kind: str, supplied=None,
                what: str = "") -> str:
        """The pinned LP contract (router / position manager / Permit2)
        for this chain (S-21). Never taken from the agent's params: a
        supplied address must equal the pin, and an unpinned chain is
        refused."""
        if supplied not in (None, "") and not evm.is_address(supplied):
            raise evm.EvmError(f"bad {what or kind} address: {supplied!r}")
        try:
            return dex_mod.resolve_pinned(
                evm.CHAINS[chain]["chain_id"], self._LP_PIN_ROLES[kind],
                supplied, getattr(self, "dex_pin_overrides", None) or {},
                what)
        except dex_mod.DexError as e:
            raise evm.EvmError(str(e))

    def rt_dex_lp_remove(self, p: dict, muse_id: str) -> dict:
        """Queue path for an LP-remove intent. Removing realizes value and
        (v4) can burn the NFT — it always needs human approval, never
        auto-executes, so it is force-queued rather than policy-evaluated."""
        intent = self._validate_dex_lp_remove(p)
        return self._run_fund_intent(intent, muse_id, [], "dex_lp_remove",
                                     force_queue=True)

    def rt_dex_lp_claim(self, p: dict, muse_id: str) -> dict:
        """Queue path for an LP fee-claim intent. Claims move tokens into
        the wallet — force-queued for human approval like removes."""
        intent = self._validate_dex_lp_claim(p)
        return self._run_fund_intent(intent, muse_id, [], "dex_lp_claim",
                                     force_queue=True)

    def _dex_wallet_address(self, chain):
        """This wallet's address on an EVM chain, or None when no seed is
        loaded (display only — never used to sign)."""
        try:
            return self._evm_key(chain)[1].lower()
        except Exception:
            return None

    def _dex_swap_checks(self, p: dict) -> dict:
        """The decode-before-signing bounds for a queued swap, for the
        human: the pinned contract the venue's tx must target (and, for a
        token sell, approve), the required recipient, the exact sell and
        minimum buy."""
        out = {"target": None, "target_role": None, "target_source": None,
               "spender": None, "recipient": self._dex_wallet_address(
                   p.get("chain")),
               "sell_token": p.get("sell_token"),
               "sell_amount_wei": p.get("sell_amount_wei"),
               "buy_token": p.get("buy_token"),
               "min_buy_amount_wei": p.get("min_buy_amount_wei"),
               "refused": None}
        try:
            venue = dex_mod.normalize_venue(p.get("venue"))
            cid = evm.CHAINS[p["chain"]]["chain_id"]
            role = dex_mod.VENUE_SWAP_TARGET[venue]
            addr = dex_mod.pinned_contract(cid, role, self.dex_pin_overrides)
        except (dex_mod.DexError, KeyError) as e:
            out["refused"] = str(e)
            return out
        accepted = dex_mod.pinned_set(cid, role, self.dex_pin_overrides)
        out.update({"target": addr, "target_role": role,
                    "target_source": dex_mod.pin_source(
                        cid, role, self.dex_pin_overrides),
                    "accepted_targets": accepted,
                    "selectors": [dex_mod.SELECTOR_NAMES[s] for s in
                                  dex_mod.SWAP_SELECTORS[role]]})
        if role == dex_mod.PIN_ALLOWANCE_HOLDER:
            # The inner contract is checked here when the swap executes.
            out["settler_registry"] = dex_mod.SETTLER_REGISTRY
        if not dex_mod._is_native_token(p.get("sell_token") or ""):
            spender_role = dex_mod.VENUE_APPROVAL_SPENDER[venue]
            try:
                out["spender"] = dex_mod.pinned_contract(
                    cid, spender_role, self.dex_pin_overrides)
            except dex_mod.DexError as e:
                out["refused"] = str(e)
            if spender_role == dex_mod.PIN_PERMIT2:
                # Permit2 stage 2 goes to the router the tx targets: one
                # of the accepted routers, exact amount.
                out["permit2_spender"] = sorted(accepted)
        return out

    def _dex_lp_checks(self, p: dict) -> dict:
        """What an LP add is bound to before signing, for the human: the
        pinned contracts (with their source), the position recipient, and
        each leg's cap under the policy key it counts against."""
        out = {"contracts": {}, "recipient": self._dex_wallet_address(
                   p.get("chain")),
               "legs": [{"token": p.get(t), "policy_key":
                         dex_mod.dex_asset_key(p.get(t) or ""),
                         "max_wei": p.get(a)}
                        for t, a in (("token_a", "amount_a_wei"),
                                     ("token_b", "amount_b_wei"))],
               "refused": None}
        kinds = (("v4", "permit2") if p.get("protocol") == "v4"
                 else (p.get("protocol"),))
        try:
            cid = evm.CHAINS[p["chain"]]["chain_id"]
            for kind in kinds:
                role = self._LP_PIN_ROLES[kind]
                out["contracts"][role] = {
                    "address": dex_mod.pinned_contract(
                        cid, role, self.dex_pin_overrides),
                    "source": dex_mod.pin_source(cid, role,
                                                 self.dex_pin_overrides)}
        except (dex_mod.DexError, KeyError) as e:
            out["refused"] = str(e)
        return out

    def rt_dex_venues(self, p: dict, muse_id: str) -> dict:
        """Read-only: the user's recommended swap venues (SPEC §10 v2).

        No funds move; this reports the venue recommendation list. The
        list is advisory — a dex_swap naming another venue is queued
        with a warning, and the human's per-transaction approval is what
        authorizes the venue. The list comes from dex.recommended_venues
        in spellbook.json (default: matcha + uniswap) and takes effect
        on daemon restart.
        """
        pinned = {}
        for cid in sorted(set(dex_mod.PINNED_CONTRACTS)
                          | set(self.dex_pin_overrides)):
            pinned[str(cid)] = {
                role: {"address": addr,
                       "source": dex_mod.pin_source(cid, role,
                                                    self.dex_pin_overrides),
                       # Every address accepted for the role (official
                       # alternates, e.g. Universal Router versions).
                       "accepted": dex_mod.pinned_set(
                           cid, role, self.dex_pin_overrides)}
                for role, addr in sorted(dex_mod.pinned_contracts(
                    cid, self.dex_pin_overrides).items())}
        return {
            "recommended_venues": list(self.dex_recommended_venues),
            # S-20/S-21: the only contracts swaps and LP calls may target.
            # A venue or LP protocol whose contract is not pinned for a
            # chain is refused there.
            "pinned_contracts": pinned,
            "known_venues": {
                v: {"env_key": dex_mod.VENUE_ENV_KEYS[v],
                    "key_required": v not in dex_mod.VENUES_KEY_OPTIONAL,
                    "chain_ids": sorted(dex_mod.VENUE_CHAINS[v])}
                for v in dex_mod.KNOWN_VENUES
            },
            "note": ("the list is a recommendation, not a gate: other "
                     "venues trigger a warning on the queued intent and "
                     "your approval authorizes them. To change the list, "
                     "set dex.recommended_venues in spellbook.json (0600, "
                     "daemon-user-owned) and restart the daemon"),
        }

    # ------------------------------------------------------------ contract intents
    def _validate_contract_deploy(self, p: dict) -> dict:
        """Schema + value validation for a contract_deploy intent.

        Returns the normalized intent or raises evm.EvmError (fail
        closed). A trial ABI-encode of the constructor args runs here so
        malformed args are refused BEFORE the human spends an approval on
        a deploy that could never execute; execution re-encodes from the
        stored decoded fields.
        """
        fields = set(p)
        if not fields.issubset(CONTRACT_DEPLOY_FIELDS) or "intent" not in p:
            raise evm.EvmError(
                "schema violation: unknown contract_deploy fields rejected")
        if p.get("intent") != "contract_deploy":
            raise evm.EvmError("schema violation: intent != contract_deploy")
        chain = p.get("chain")
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        bytecode = p.get("bytecode", "")
        if not (isinstance(bytecode, str) and bytecode.startswith("0x")):
            raise evm.EvmError("bytecode must be 0x-prefixed hex")
        try:
            code = bytes.fromhex(bytecode[2:])
        except ValueError:
            raise evm.EvmError("bytecode is not valid hex")
        if not code:
            raise evm.EvmError("bytecode is empty — nothing to deploy")
        if len(code) > 49152:
            raise evm.EvmError(
                f"init bytecode {len(code)} bytes exceeds the EIP-3860 "
                "init-code limit (49152) — refusing")
        args = p.get("constructor_args") or []
        if not isinstance(args, list):
            raise evm.EvmError("constructor_args must be a list")
        ctor_abi = p.get("constructor_abi")
        try:
            abi_mod.encode_constructor(bytecode, ctor_abi, args)
        except abi_mod.AbiError as e:
            raise evm.EvmError(f"constructor args do not match ABI: {e}")
        value_wei = p.get("value_wei", 0)
        if not isinstance(value_wei, int) or isinstance(value_wei, bool) \
                or value_wei < 0:
            raise evm.EvmError("value_wei must be a non-negative integer")
        gas_limit = p.get("gas_limit")
        if gas_limit is not None and (
                not isinstance(gas_limit, int) or isinstance(gas_limit, bool)
                or not 0 < gas_limit <= 15_000_000):
            raise evm.EvmError(
                "gas_limit must be a positive integer (<= 15M); omit it to "
                "estimate from the node at execution")
        purpose = p.get("purpose", "")
        if not isinstance(purpose, str):
            raise evm.EvmError("purpose must be a string")
        intent = {"intent": "contract_deploy", "chain": chain,
                  "bytecode": bytecode, "constructor_args": args,
                  "value_wei": value_wei, "purpose": purpose}
        if ctor_abi is not None:
            intent["constructor_abi"] = ctor_abi
        if gas_limit is not None:
            intent["gas_limit"] = gas_limit
        return intent

    def _validate_contract_call(self, p: dict, *, view: bool) -> dict:
        """Shared schema + value validation for contract_call / _view.

        view=True: stateMutability must be view/pure (when declared).
        view=False: stateMutability must NOT be view/pure (when declared)
        — a read-only method sent as a transaction is caller confusion,
        refused fail-closed. Trial-encodes the args against the ABI.
        """
        want = "contract_call_view" if view else "contract_call"
        allowed = CONTRACT_CALL_VIEW_FIELDS if view else CONTRACT_CALL_FIELDS
        fields = set(p)
        if not fields.issubset(allowed) or "intent" not in p:
            raise evm.EvmError(
                f"schema violation: unknown {want} fields rejected")
        if p.get("intent") != want:
            raise evm.EvmError(f"schema violation: intent != {want}")
        chain = p.get("chain")
        if chain not in evm.CHAINS:
            raise evm.EvmError(f"unknown EVM chain: {chain!r}")
        contract = p.get("contract", "")
        if not evm.is_address(contract):
            raise evm.EvmError(f"bad contract address: {contract!r}")
        method_abi = p.get("method_abi")
        if not isinstance(method_abi, dict):
            raise evm.EvmError("method_abi must be an ABI JSON object")
        method = p.get("method", "")
        if method_abi.get("name") != method:
            raise evm.EvmError(
                "method does not match method_abi name "
                f"({method!r} != {method_abi.get('name')!r})")
        mut = method_abi.get("stateMutability")
        if mut in ("view", "pure"):
            if not view:
                raise evm.EvmError(
                    f"method {method!r} is {mut} — use contract_call_view, "
                    "not a transaction")
        elif not view and mut is not None:
            pass  # state-changing (or undeclared) — fine for contract_call
        elif view and mut is not None:
            raise evm.EvmError(
                f"method {method!r} is {mut}, not view/pure — "
                "contract_call_view is read-only")
        args = p.get("args") or []
        if not isinstance(args, list):
            raise evm.EvmError("args must be a list")
        try:
            abi_mod.encode_function_call(method_abi, args)
        except abi_mod.AbiError as e:
            raise evm.EvmError(f"args do not match method ABI: {e}")
        intent = {"intent": want, "chain": chain, "contract": contract,
                  "method": method, "method_abi": method_abi, "args": args}
        if not view:
            value_wei = p.get("value_wei", 0)
            if not isinstance(value_wei, int) or isinstance(value_wei, bool) \
                    or value_wei < 0:
                raise evm.EvmError(
                    "value_wei must be a non-negative integer")
            gas_limit = p.get("gas_limit")
            if gas_limit is not None and (
                    not isinstance(gas_limit, int)
                    or isinstance(gas_limit, bool)
                    or not 0 < gas_limit <= 15_000_000):
                raise evm.EvmError(
                    "gas_limit must be a positive integer (<= 15M); omit "
                    "it to estimate from the node at execution")
            purpose = p.get("purpose", "")
            if not isinstance(purpose, str):
                raise evm.EvmError("purpose must be a string")
            intent.update({"value_wei": value_wei, "purpose": purpose})
            if gas_limit is not None:
                intent["gas_limit"] = gas_limit
        return intent

    def rt_contract_deploy(self, p: dict, muse_id: str) -> dict:
        """Queue a contract deployment for human approval (SPEC §10 v3).

        force_queue: arbitrary init code is a capability — a deploy can
        do anything the key can do, so value-threshold policy
        auto-approval is the wrong control. The human reviewing purpose
        + chain + constructor args is the control (same precedent as
        message_sign and dex_lp_remove). Native value sent to the
        constructor counts toward the caps.
        """
        intent = self._validate_contract_deploy(p)
        return self._run_fund_intent(intent, muse_id, [], "contract_deploy",
                                     force_queue=True)

    def rt_contract_call(self, p: dict, muse_id: str) -> dict:
        """Queue a contract method call for human approval (SPEC §10 v3).

        force_queue for the same reason as contract_deploy: arbitrary
        calldata is a capability even at value 0 (a 0-value call can e.g.
        approve a token spender). The value leg, when nonzero, is still
        recorded to velocity on execution so the 24h accounting stays
        honest.
        """
        intent = self._validate_contract_call(p, view=False)
        value_wei = intent.get("value_wei", 0)
        entries = [(intent["chain"], "native", value_wei)] if value_wei else []
        return self._run_fund_intent(intent, muse_id, entries,
                                     "contract_call", force_queue=True)

    def rt_contract_call_view(self, p: dict, muse_id: str) -> dict:
        """Read-only contract call (SPEC §10 v3). No queue, no approval,
        no ledger entry — like the other read routes (status, addresses).
        Nothing is signed; the daemon only needs a configured RPC."""
        intent = self._validate_contract_call(p, view=True)
        chain = intent["chain"]
        entry = (self.evm_cfg.get("chains") or {}).get(chain) or {}
        if not entry.get("enabled") or not entry.get("rpc_url"):
            return {"ok": False,
                    "error": f"chain submission not configured for {chain}"}
        info = evm.CHAINS[chain]
        rpc = evm.Rpc(entry["rpc_url"])
        try:
            if rpc.chain_id() != info["chain_id"]:
                return {"ok": False, "error":
                        f"RPC reports a different chain id than {chain} "
                        "— aborting"}
            data_hex = abi_mod.encode_function_call(intent["method_abi"],
                                                    intent["args"])
            from_addr = None
            if self._signing_seed() is not None:
                _, from_addr = self._evm_key(chain)
            raw = rpc.eth_call(intent["contract"], data_hex, from_addr)
        except evm.EvmError as e:
            return {"ok": False, "error": str(e)}
        outputs = [o.get("type") for o in
                   intent["method_abi"].get("outputs", [])]
        try:
            result = abi_mod.decode_abi(outputs, raw)
        except abi_mod.AbiError as e:
            return {"ok": False,
                    "error": f"return data does not match ABI outputs: {e}"}
        out = {"ok": True, "chain": chain, "contract": intent["contract"],
               "method": intent["method"], "result": result}
        if len(result) == 1:
            out["value"] = result[0]
        return out

    # ------------------------------------------------------------ offer intents
    def _chia_offer_guards(self, params: dict, chain: str,
                           forge: bool = False) -> None:
        """Fail-fast checks shared by every offer intent.

        Mainnet-without-flag and missing-seed refuse exactly like the
        transfer path. There is no destination to prefix-check — offers
        name assets, not addresses. ``forge`` caps the fee by
        chia.forge_max_fee_mojos instead: a Forge offer pays the fee for the
        whole pool settlement, about 5 x 10^9 mojos at the node's floor —
        a hundred times the plain-offer cap.
        """
        if chain == "chia-mainnet" and not self.chia_cfg.get(
                "mainnet_submit_enabled"):
            raise chia.SageError(
                "mainnet submission refused for chia-mainnet — needs the "
                "separately-authorized mainnet_submit_enabled flag (§10.14-17)")
        if self._signing_seed() is None:
            raise chia.SageError("no seed configured — cannot sign")
        fee = params.get("fee_mojos", 0)
        if isinstance(fee, bool) or not isinstance(fee, int) or fee < 0:
            raise chia.SageError("fee_mojos must be a non-negative integer")
        mx = self._forge_max_fee_mojos() if forge else self._max_fee_mojos()
        if fee > mx:
            key = "forge_max_fee_mojos" if forge else "max_offer_fee_mojos"
            raise chia.SageError(
                f"fee_mojos {fee} exceeds chia.{key} {mx} — refusing")

    def _forge_max_fee_mojos(self) -> int:
        from spellbook.config import DEFAULT_FORGE_MAX_FEE_MOJOS
        return int(self.chia_cfg.get("forge_max_fee_mojos",
                                     DEFAULT_FORGE_MAX_FEE_MOJOS))

    def _max_fee_mojos(self) -> int:
        from spellbook.config import DEFAULT_MAX_OFFER_FEE_MOJOS
        return int(self.chia_cfg.get("max_offer_fee_mojos",
                                     DEFAULT_MAX_OFFER_FEE_MOJOS))

    def _check_offer_balances(self, rpc, legs: list, fee_mojos: int) -> None:
        """Fail closed when the wallet cannot fund the offer's give side.

        legs are (asset, amount) with asset "native", 64-hex CAT, or
        "nft:<launcher-id>". NFT legs are verified by ownership (the NFT
        must still be in the wallet), not by a fungible balance.
        """
        xch_need = fee_mojos
        nft_launchers = [a[4:] for a, _ in legs if a.startswith("nft:")]
        if nft_launchers:
            owned = {str(n.get("launcher_id") or "").lower()
                     for n in rpc.get_nfts(offset=0, limit=1000)}
            for lid in nft_launchers:
                if lid.lower() not in owned:
                    raise chia.SageError(
                        f"offered NFT {lid[:16]}… is no longer in this "
                        "wallet — refusing")
        for asset, amount in legs:
            if asset == "native":
                xch_need += amount
            elif asset.startswith("nft:"):
                continue
            else:
                bal = chia.cat_balance(rpc, asset)
                if bal < amount:
                    raise chia.SageError(
                        f"insufficient CAT balance: have {bal} mojos of "
                        f"{asset[:16]}…, need {amount}")
        if xch_need:
            bal = chia.amount_to_int(rpc.sync_status()["selectable_balance"])
            if bal < xch_need:
                raise chia.SageError(
                    f"insufficient XCH balance: have {bal} mojos, need "
                    f"{xch_need}")

    @staticmethod
    def _by_policy_key(entries: list) -> list:
        """One entry per policy key, so no split or respelling of an asset
        is judged in parts."""
        totals: dict = {}
        for chain, asset, amount in entries:
            key = policy_key(chain, asset)
            totals[key] = totals.get(key, 0) + amount
        return [(c, a, m) for (c, a), m in totals.items()]

    def _over_caps(self, params: dict) -> str | None:
        """Why the hard caps forbid this intent right now, or None. An
        intent whose amounts cannot be read cannot be held to a cap."""
        try:
            entries = self._by_policy_key(self._velocity_entries(params))
        except Exception as e:  # noqa: BLE001 — a stored item of any shape
            return f"its amounts cannot be read ({type(e).__name__})"
        for chain, asset, amount in entries:
            reason = over_cap(self.policy, chain, asset, amount,
                              self.spent_last_24h(chain, asset))
            if reason:
                return f"{chain}:{asset}: {reason}"
        return None

    def _decide_fund_intent(self, entries: list) -> tuple:
        """Policy over each (chain, asset, amount) leg of a fund-moving intent.

        Any denied leg denies the intent; any queued leg queues it; all
        approved executes. Destination is "" — offers name no destination,
        so a configured destination allowlist denies them fail-closed.
        """
        queued_reasons = []
        for (chain, asset, amount) in self._by_policy_key(entries):
            d = evaluate(self.policy, chain, asset, amount, "",
                         self.spent_last_24h(chain, asset))
            if d.verdict == "denied":
                return ("denied", d.reason)
            if d.verdict == "queued":
                queued_reasons.append(f"{asset}: {d.reason}")
        if queued_reasons:
            return ("queued", "; ".join(queued_reasons))
        return ("approved", "within policy")

    def _velocity_entries(self, params: dict) -> list:
        """(chain, asset, amount) legs whose movement counts toward velocity.

        Transfers keep today's single-leg shape. offer_make counts the
        encumbered offered legs; offer_take counts what we give (the
        request-time _give legs, re-verified at execution); offer_cancel
        counts nothing — the coins return to the wallet and the make
        already counted them. Mint/DID/option/coin-op intents count the
        fee leg (native) plus any asset the wallet gives up: option_mint
        counts the underlying leg, bulk_send and multi_send count every
        payment leg. message_sign moves nothing and counts nothing.
        """
        intent = params.get("intent")
        chain = params["chain"]
        if intent in ("offer_make", "offer_take", "forge_swap"):
            # Merge per asset (Sage sums duplicate legs) and count the
            # offer fee against native: policy sees exactly what the
            # wallet spends, never a split leg or an uncounted fee.
            # forge_swap gives exactly its offered leg (the Forge offer).
            side = "_give" if intent == "offer_take" else "offered"
            legs = [(it["asset"], it["amount_mojos"]) for it in params[side]]
            fee = params.get("fee_mojos", 0)
            if fee:
                legs.append(("native", fee))
            return [(chain, a, m) for a, m in _merge_legs(legs)]
        if intent in ("offer_cancel", "message_sign"):
            return []
        if intent == "dex_swap":
            # Same key policy used (S-21): either native representation
            # is "native", whatever its case.
            return [(chain, dex_mod.dex_asset_key(params.get("sell_token", "")),
                     params["sell_amount_wei"])]
        if intent == "dex_lp_add":
            # v2/v3: exact desired amounts; v4: hard max spends. Either
            # way the approved bounds are what counts toward velocity,
            # keyed exactly as policy keyed them (native leg = "native").
            return [(chain, dex_mod.dex_asset_key(params["token_a"]),
                     params["amount_a_wei"]),
                    (chain, dex_mod.dex_asset_key(params["token_b"]),
                     params["amount_b_wei"])]
        if intent in ("dex_lp_remove", "dex_lp_claim"):
            # These receive value rather than spend it; the human approval
            # is the control, so nothing counts toward velocity.
            return []
        if intent in ("contract_deploy", "contract_call"):
            # Native coin sent along leaves the wallet like any payment (a
            # payable constructor keeps it).
            value = params.get("value_wei", 0)
            return [(chain, "native", value)] if value else []
        fee = params.get("fee_mojos", 0)
        if intent == "option_exercise":
            # The strike is paid to the option's creator (Sage
            # exercise_options settles it to creator_puzzle_hash): one give
            # leg per strike asset, read from Sage at request time and
            # re-verified at execution. The exercised option singleton
            # itself is a non-fungible move, counted as its own entry.
            legs = [("native", fee)] if fee else []
            for leg in params.get("_strike") or []:
                legs.append((leg["asset"], leg["amount_mojos"]))
            for oid in params.get("option_ids") or []:
                legs.append((f"option:{oid}", 1))
            return [(chain, a, m) for a, m in _merge_legs(legs)]
        if intent in ("option_transfer", "did_transfer", "nft_assign_did"):
            # Non-fungible moves are never a zero-value fee: each singleton
            # that changes hands (or ownership binding) is its own entry.
            prefix = {"option_transfer": "option", "did_transfer": "did",
                      "nft_assign_did": "nft"}[intent]
            id_key = {"option_transfer": "option_ids",
                      "did_transfer": "did_ids",
                      "nft_assign_did": "nft_ids"}[intent]
            legs = [("native", fee)] if fee else []
            for i in params.get(id_key) or []:
                legs.append((f"{prefix}:{i}", 1))
            return [(chain, a, m) for a, m in _merge_legs(legs)]
        if intent == "option_mint":
            leg = params.get("underlying") or {}
            aid = leg.get("asset_id")
            a = aid.lower() if aid else "native"
            amt = leg.get("amount", 0)
            if a == "native":
                return [(chain, "native", fee + amt)]
            return [(chain, "native", fee), (chain, a, amt)]
        if intent == "bulk_send":
            asset = params.get("asset", "native")
            kind, ref = chia_asset_kind(asset)
            a = "native" if kind == "native" else ref
            total = len(params.get("addresses") or []) * params.get(
                "amount_mojos", 0)
            if a == "native":
                # One merged native entry — evaluate() is per-entry, so
                # separate amount and fee entries would under-count.
                return [(chain, "native", total + fee)]
            return [(chain, a, total), (chain, "native", fee)]
        if intent == "multi_send":
            # Merge per asset (same reason as bulk_send) so a mixed batch
            # is evaluated at its true total per asset.
            totals: dict = {}
            for pay in params.get("payments") or []:
                aid = pay.get("asset_id")
                a = aid.lower() if aid else "native"
                totals[a] = totals.get(a, 0) + pay.get("amount", 0)
            totals["native"] = totals.get("native", 0) + fee
            return [(chain, a, t) for a, t in totals.items()]
        asset = params.get("asset", "native")
        amount = params.get("amount_mojos", params.get("amount_wei",
                            params.get("amount_lamports")))
        if intent in ("nft_mint", "did_create", "did_normalize", "cat_issue",
                      "clawback_finalize", "coin_combine", "coin_split",
                      "coin_autocombine"):
            # Creations and self-to-self coin ops: only the fee leaves.
            return [(chain, "native", fee)]
        return [(chain, asset, amount)]

    def _record_velocity_entries(self, params: dict) -> None:
        for (chain, asset, amount) in self._velocity_entries(params):
            self._record_velocity(chain, asset, amount)

    def _run_fund_intent(self, params: dict, muse_id: str, entries: list,
                         kind: str, force_queue: bool = False) -> dict:
        """Shared queue/approve/deny/execute path for fund-moving intents.

        Mirrors rt_request_spend's ledger discipline: queued/denied lines,
        the pre-execution "executing" line, unknown-fate handling that
        consumes velocity fail-closed, and per-leg velocity on success.

        force_queue=True skips policy evaluation and always queues: for
        contract actions that receive value rather than spend it (LP
        remove/claim) the human approval is the control, not velocity —
        and an empty entry list must never silently auto-approve.
        """
        canon = json.dumps(params, sort_keys=True).encode()
        if force_queue:
            over = self._over_caps(params)
            verdict, reason = ("denied", over) if over else (
                "queued", "contract action — human approval required")
        else:
            verdict, reason = self._decide_fund_intent(entries)
        if verdict == "approved" and params.get("intent") in ALWAYS_QUEUE_INTENTS:
            # Policy caps still deny; they never auto-approve these. An
            # option exercise pays the strike to whoever minted the option,
            # and option/DID/NFT moves hand singletons to any destination —
            # a human sees every one of them.
            verdict, reason = ("queued",
                               f"{params['intent']} always requires human "
                               "approval")
        if verdict == "queued":
            qid = str(self.next_qid); self.next_qid += 1
            self.queue[qid] = {"params": params, "muse_id": muse_id,
                               "queued_at": time.time()}
            self._save_queue()
            self.ledger.append(muse_id, canon, None, f"queued:{qid}")
            return {"ok": True, "decision": "queued", "queue_id": qid,
                    "reason": reason}
        if verdict == "denied":
            self.ledger.append(muse_id, canon, None, "denied:" + reason)
            return {"ok": True, "decision": "denied", "reason": reason}
        self.ledger.append(muse_id, canon, None, "executing")
        try:
            ex = self._execute_spend(params)
        except (evm.BroadcastUnknown, chia.BroadcastUnknown,
                chia_relay.BroadcastUnknown, solana_mod.BroadcastUnknown) as e:
            ref = (getattr(e, "tx_hash", None) or getattr(e, "signature", None)
                   or getattr(e, "reference", None))
            self._record_velocity_entries(params)
            self.ledger.append(muse_id, canon, ref,
                               "approved-submit-unknown:" + str(e))
            out = {"ok": True, "decision": "approved-submit-unknown",
                   "tx_hash": ref, "note": str(e)}
            if getattr(e, "watch", None):
                out["watch"] = e.watch  # forge_swap: what forge_status polls
            return out
        except (evm.EvmError, chia.SageError, chia_relay.RelayError,
                solana_mod.SolanaError, dex_mod.DexError) as e:
            self.ledger.append(muse_id, canon, None,
                               "approved-submit-failed:" + str(e))
            return {"ok": False, "decision": "approved-submit-failed",
                    "error": str(e)}
        self._record_velocity_entries(params)
        if ex.get("submitted"):
            self.ledger.append(muse_id, canon, ex["tx_hash"], "approved")
            out = {"ok": True, "decision": "approved",
                   "tx_hash": ex["tx_hash"],
                   "block": ex.get("block", ex.get("tx_height", ex.get("slot")))}
            # DEX executions may include exact-amount approval txs as part
            # of the single approved execution — surface them for audit.
            if ex.get("approve_tx_hash"):
                out["approve_tx_hash"] = ex["approve_tx_hash"]
            if ex.get("approve_tx_hashes"):
                out["approve_tx_hashes"] = ex["approve_tx_hashes"]
            if ex.get("buy_amount_wei") is not None:
                out["buy_amount_wei"] = ex["buy_amount_wei"]
            # What was decoded from the signed DEX call (target, selector,
            # tokens, amounts, recipient) — for the human and the audit.
            if ex.get("decoded"):
                out["decoded"] = ex["decoded"]
            _forge_result(out, ex)
            return out
        self.ledger.append(muse_id, canon, ex.get("offer_id"), "approved")
        out = {"ok": True, "decision": "approved", "note": ex.get("note", "")}
        if ex.get("offer_id"):
            out["offer_id"] = ex["offer_id"]
        if ex.get("offer"):
            out["offer"] = ex["offer"]
        return out

    def rt_offer_make(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(OFFER_MAKE_FIELDS) or "chain" not in p
                or "offered" not in p or "requested" not in p):
            return {"ok": False,
                    "error": "schema violation: offer_make needs chain, "
                             "offered[], requested[]"}
        chain = p["chain"]
        if chain not in chia.NETWORKS:
            return {"ok": False,
                    "error": f"offer_make is Chia-only, got {chain!r}"}
        try:
            self._chia_offer_guards(p, chain)
            offered = _validate_offer_legs(p["offered"], "offered")
            requested = _validate_offer_legs(p["requested"], "requested")
            expires = p.get("expires_at_second")
            if expires is not None and (
                    not isinstance(expires, int) or expires <= 0):
                raise chia.SageError(
                    "expires_at_second must be a positive unix timestamp")
            recv = p.get("receive_address")
            if recv is not None and not isinstance(recv, str):
                raise chia.SageError("receive_address must be a string")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        # All-native-XCH legs take the native offer path (local build,
        # relay chain data — Sage is never consulted). Anything else
        # keeps the existing Sage flow.
        if all(a == "native" for a, _ in offered + requested):
            return self._rt_offer_make_native(p, chain, offered, requested,
                                              muse_id)
        try:
            # NFT legs resolve to launcher ids now, so the queued intent
            # the human approves names the exact NFT (and fails fast when
            # the NFT is not in this wallet).
            rpc, _, _ = self._chia_sage_rpc(chain)
            offered = _resolve_offer_nft_legs(rpc, offered, "offered")
            requested = _resolve_offer_nft_legs(rpc, requested, "requested")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        # S2: Sage pays the requested leg to receive_address, so it must
        # be one of THIS wallet's own addresses (default: the primary
        # standard address) — the requester never picks the payee.
        try:
            network = chia.NETWORKS[chain]
            puzzle_hashes, index_for_ph = self._own_puzzle_hashes(chain)
            recv, receive_ph = self._resolve_receive_address(
                network, recv, puzzle_hashes, index_for_ph)
        except chia_sign.ChiaSignError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "offer_make", "chain": chain,
                  "offered": [{"asset": a, "amount_mojos": m}
                              for a, m in offered],
                  "requested": [{"asset": a, "amount_mojos": m}
                                for a, m in requested],
                  "fee_mojos": p.get("fee_mojos", 0),
                  "purpose": p.get("purpose", ""),
                  "receive_address": recv,
                  "_receive_ph": receive_ph.hex()}
        if expires is not None:
            params["expires_at_second"] = expires
        entries = self._velocity_entries(params)
        return self._run_fund_intent(params, muse_id, entries, "offer_make")

    # ------------------------------------------------------------ Forge swap
    #
    # docs/FORGE_SWAP.md. The requester sends bounds; the daemon quotes from
    # the router in ITS config, shows the human the route it found, and on
    # approval has the offer made — by Sage (the offer_make path: own payee,
    # own coins, balance-checked) or, when chia.forge_offer_transport is
    # "relay", built and signed locally from relay coin state (XCH -> CAT
    # only) — then rehearses it, settles it once, and hands back what to
    # watch. The daemon never signs a spend the router built.
    #
    # Once the offer has been made, the signed offer is in the router's hands
    # (the rehearsal carries it) and anyone holding it can fill it until it
    # expires, whatever the router answered. So every outcome short of a
    # proven settle leaves the offer OPEN on record: a second swap of the same
    # pair is refused until it expires or the human cancels it (offer_cancel),
    # and velocity counts it, fail-closed (review 2026-10-17, finding 1).

    @staticmethod
    def _forge_asset(asset) -> tuple:
        """(daemon form, Forge id) for a swap leg: XCH or a CAT, never an NFT."""
        kind, ref = chia_asset_kind(asset)
        if kind == "native":
            return ("native", forge_mod.NATIVE_ID)
        if kind == "cat" and ref != forge_mod.NATIVE_ID:
            return (ref, ref)
        raise chia.SageError(
            f"forge_swap trades XCH and CATs only, got {asset!r}")

    def _forge_offer_ttl(self) -> int:
        """Seconds an approved swap's offer stays valid. Short on purpose: an
        offer the router refused, or whose fate is unknown, dies on its own
        instead of staying fillable in the wild."""
        ttl = self.chia_cfg.get("forge_offer_ttl_seconds", 600)
        if isinstance(ttl, bool) or not isinstance(ttl, int):
            ttl = 600
        return max(120, min(ttl, 3600))

    def _forge_offer_transport(self) -> str:
        """Which custody path builds a Forge swap's offer: ``"sage"``
        (default; Sage makes the offer) or ``"relay"`` (the daemon
        builds and signs it locally via chia_offer, reading coins from
        the Chia relay — no Sage).  Operator config only
        (``chia.forge_offer_transport``), never requester input; an
        unknown value fails closed."""
        transport = self.chia_cfg.get("forge_offer_transport", "sage")
        if transport not in ("sage", "relay"):
            raise chia.SageError(
                f"chia.forge_offer_transport {transport!r} is not 'sage' "
                "or 'relay' — refusing")
        return transport
    def _forge_floor(self, expected_out) -> int:
        """The least a swap may ask for, given the quote the human was shown.
        The requester's own minimum can only be stricter: it comes from the
        agent, and an offer signed at 1 mojo can be filled by anyone."""
        if isinstance(expected_out, bool) or not isinstance(expected_out, int) \
                or expected_out <= 0:
            raise chia.SageError(
                "forge_swap: no approved quote to hold this swap to — "
                "re-request")
        drop = self.chia_cfg.get("forge_max_quote_drop_bps",
                                 DEFAULT_FORGE_MAX_QUOTE_DROP_BPS)
        if isinstance(drop, bool) or not isinstance(drop, int) \
                or not 0 <= drop <= 1000:
            raise chia.SageError(
                "chia.forge_max_quote_drop_bps must be an integer from 0 to "
                "1000")
        return -(-expected_out * (10_000 - drop) // 10_000)  # rounded up

    def _forge_open_offers(self) -> dict:
        """offer_id -> {chain, give, take, expires} for Forge offers made and not
        proven settled, expired ones dropped."""
        try:
            with open(self.forge_open_path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        now = int(time.time())
        live = {k: v for k, v in (data if isinstance(data, dict) else {}).items()
                if isinstance(v, dict) and int(v.get("expires", 0)) > now}
        if live != data:
            _atomic_write_json(self.forge_open_path, live)
        return live

    def _forge_mark_open(self, offer_id: str, chain: str, give: str, take: str,
                         expires: int) -> None:
        live = self._forge_open_offers()
        live[offer_id] = {"chain": chain, "give": give, "take": take,
                          "expires": expires}
        _atomic_write_json(self.forge_open_path, live)

    def _forge_mark_settled(self, offer_id: str) -> None:
        live = self._forge_open_offers()
        if live.pop(offer_id, None) is not None:
            _atomic_write_json(self.forge_open_path, live)

    def _forge_refuse_if_open(self, chain: str, give: str, take: str) -> None:
        for offer_id, o in self._forge_open_offers().items():
            if (o.get("chain"), o.get("give"), o.get("take")) == (chain, give, take):
                raise chia.SageError(
                    f"an earlier Forge offer for this pair ({offer_id}) may still "
                    f"fill until {o['expires']} (unix); wait for it to expire, "
                    "confirm it with forge_status, or cancel it with offer_cancel")

    def _cat_lineage_proof(self, chain: str, asset: str, coin: dict) -> dict:
        """Derive a CAT coin's lineage proof from public chain data.

        The parent coin record (relay/coinset) gives the parent's
        parent, puzzle hash and amount; the parent's puzzle reveal
        (coinset puzzle-and-solution, read-only) must be the canonical
        CAT puzzle for ``asset`` — its inner puzzle hash completes the
        proof.  Eve coins (parent not a CAT spend) and any mismatch
        fail closed before an offer exists."""
        from spellbook import chia_offer, chia_relay, chia_sign
        parent_id = coin.get("parent_coin_info") or ""
        states = self._read_coin_ids(chain, [parent_id])
        parents = [c for c in states.get("coins") or []
                   if c.get("coin_id") == parent_id]
        if not parents:
            raise chia_relay.RelayError(
                f"CAT coin parent {parent_id[:16]}… not found — "
                "cannot derive lineage proof, refusing")
        parent = parents[0]
        spent_height = parent.get("spent_height")
        if not spent_height:
            raise chia_relay.RelayError(
                "CAT coin parent is not spent on chain — refusing")
        network = chia.NETWORKS[chain]
        reveal = chia_relay.CoinsetReads(network).puzzle_and_solution(
            parent_id, int(spent_height))["puzzle_reveal"]
        try:
            parsed = chia_offer.parse_cat_puzzle(
                chia_sign.deser(bytes.fromhex(reveal)))
        except Exception as e:
            raise chia_relay.RelayError(
                f"CAT parent puzzle unreadable: {e}") from e
        if parsed is None or parsed[0] != asset:
            raise chia_relay.RelayError(
                "CAT coin parent is not a canonical CAT spend for this "
                "asset (eve coin?) — refusing")
        inner_ph = chia_sign.sha256tree(parsed[1])
        if chia_offer.cat_puzzle_hash(asset, inner_ph).hex() != \
                parent.get("puzzle_hash"):
            raise chia_relay.RelayError(
                "CAT lineage proof does not match parent puzzle hash "
                "— refusing")
        return {
            "lineage_parent_name": parent["parent_coin_info"],
            "lineage_inner_puzzle_hash": inner_ph.hex(),
            "lineage_amount": int(parent["amount_mojos"]),
        }

    def _cat_select(self, chain: str, asset: str, index_for_ph: dict,
                    need: int, exclude: set | None = None) -> list:
        """Largest-first CAT input selection for one asset.

        Reads coins at the CAT outer puzzle hash over every own inner
        puzzle hash, skips spent/encumbered coins, and derives each
        selected coin's lineage proof.  Returns [CatInput]."""
        from spellbook import chia_offer, chia_relay
        excluded = exclude or set()
        outer_for_inner = {}
        for inner_hex, idx in index_for_ph.items():
            outer = chia_offer.cat_puzzle_hash(
                asset, bytes.fromhex(inner_hex)).hex()
            outer_for_inner[outer] = idx
        coins = self._read_coins(chain, list(outer_for_inner))
        unspent = [c for c in coins
                   if c.get("spent_height") is None
                   and c.get("coin_id") not in excluded]
        unspent.sort(key=lambda c: int(c.get("amount_mojos", 0)),
                     reverse=True)
        selected, total = [], 0
        for c in unspent:
            if total >= need:
                break
            idx = outer_for_inner.get(c.get("puzzle_hash"))
            if idx is None:
                continue
            proof = self._cat_lineage_proof(chain, asset, c)
            selected.append(chia_offer.CatInput(
                asset=asset,
                parent_coin_info=bytes.fromhex(c["parent_coin_info"]),
                puzzle_hash=bytes.fromhex(c["puzzle_hash"]),
                amount=int(c["amount_mojos"]),
                index=idx,
                lineage_parent_name=bytes.fromhex(
                    proof["lineage_parent_name"]),
                lineage_inner_puzzle_hash=bytes.fromhex(
                    proof["lineage_inner_puzzle_hash"]),
                lineage_amount=proof["lineage_amount"]))
            total += int(c["amount_mojos"])
        if total < need:
            raise chia_relay.RelayError(
                f"insufficient CAT {asset[:12]}… via relay: have {total} "
                f"mojos, need {need}")
        return selected

    def _make_forge_offer_relay(self, chain: str, give: str, take: str,
                                amount_in: int, amount_out: int, fee: int,
                                expires: int, params: dict) -> tuple:
        """Build a Forge swap's offer locally (relay transport).

        The Sage-free twin of the ``offer_make`` step in
        :meth:`_execute_forge_swap`: coins are read fresh from the Chia
        relay, the offer is built and signed locally via
        :mod:`spellbook.chia_offer` with a protocol-level expiry, and
        the full offer record is stored locally (status ``open``) so
        its maker coins are encumbered for every other selection and
        :meth:`rt_forge_status` / offer cancellation can work from the
        relay alone.  Shapes: XCH → CAT, CAT → XCH and CAT → CAT, one
        leg each, requested leg paid to the approved own receive
        puzzle hash; anything else fails closed.  Returns
        (offer_id, offer).  Raises RelayError on any refusal before
        the offer exists — nothing has left the machine at that point.
        """
        from spellbook import chia_offer, chia_relay
        give_ok = give == "native" or chia_offer.is_cat_asset(give)
        take_ok = take == "native" or chia_offer.is_cat_asset(take)
        if not give_ok or not take_ok or give == take:
            raise chia_relay.RelayError(
                "the relay Forge path builds XCH <-> CAT offers only "
                f"(got {give!r} -> {take!r}) — refusing")
        if not self._offer_native_route(chain):
            raise chia_relay.RelayError(
                "relay Forge offers need a configured Chia relay "
                f"(chia.relay_urls[{chia.NETWORKS[chain]}]) — refusing")
        # An open Forge offer with no local relay record (a Sage-made
        # one) has maker coins this path cannot see; selecting around
        # it could double-commit a coin.  Same-pair opens already
        # refused in _execute_forge_swap, so any such record here is
        # another pair's.
        for oid in self._forge_open_offers():
            rec = self._offer_load(oid)
            if rec is None or rec.get("transport") != "forge-relay":
                raise chia_relay.RelayError(
                    f"Forge offer {oid} is still open and its coins are "
                    "not visible to the relay path — wait for it to "
                    "expire, confirm it with forge_status, or cancel it "
                    "before a relay Forge swap")
        if (give != "native"
                and self.chia_cfg.get("coinset_fallback") is not True):
            raise chia_relay.RelayError(
                "selling a CAT on the relay path looks up each coin's parent "
                "at coinset.org, which the relay cannot answer; set "
                "chia.coinset_fallback to true to allow it — refusing")
        receive_ph_hex = params.get("_receive_ph")
        if not receive_ph_hex:
            raise chia_relay.RelayError(
                "approved forge_swap carries no receive puzzle hash — refusing")
        receive_ph = bytes.fromhex(receive_ph_hex)
        (rpc, network, master_sk, unspent, index_for_ph,
         puzzle_hashes) = self._native_relay_coins(chain)
        if receive_ph.hex() not in index_for_ph:
            raise chia_relay.RelayError(
                "approved receive puzzle hash is not ours — refusing")
        exclude = self._open_offer_coin_ids()
        xch_need = (amount_in if give == "native" else 0) + fee
        inputs = (self._native_select(unspent, index_for_ph, xch_need,
                                      exclude=exclude)[0]
                  if xch_need > 0 else [])
        cat_inputs = (self._cat_select(chain, give, index_for_ph,
                                       amount_in, exclude=exclude)
                      if give != "native" else [])
        requested = [chia_offer.RequestedPayment(
            take, receive_ph, amount_out,
            memos=[receive_ph] if take != "native" else [])]
        built = chia_offer.make_offer(
            master_sk, network,
            offered=[(give, amount_in)],
            requested=requested,
            xch_inputs=inputs,
            change_ph=bytes.fromhex(puzzle_hashes[0]),
            fee=fee,
            expires_at_second=expires,
            cat_inputs=cat_inputs,
        )
        payout_ph = (receive_ph if take == "native" else
                     chia_offer.cat_puzzle_hash(take, receive_ph))
        self._offer_store({
            "offer_id": built.offer_id,
            "offer": built.offer_str,
            "bundle_hex": built.bundle_bytes.hex(),
            "maker_coins": built.maker_coins,
            "offered": [[a, m] for a, m in built.offered],
            "requested": [[a, m] for a, m in built.requested],
            "nonce": built.nonce.hex(),
            "status": "open",
            "chain": chain,
            "network": network,
            "transport": "forge-relay",
            "created_at": time.time(),
            "expires_at_second": expires,
            "receive_ph": receive_ph.hex(),
            "payout_asset": take,
            "payout_ph": payout_ph.hex(),
            "cat_payout_ph": (payout_ph.hex() if take != "native"
                              else None),
        })
        return built.offer_id, built.offer_str

    @staticmethod
    def _forge_display(intent, pick_out: int) -> dict:
        """The quote's figures for the approval card, typed and bounded: these
        come from the router, so they are information, never a guarantee."""
        def num(v):
            return v if isinstance(v, int) and not isinstance(v, bool) and abs(v) < 10**12 else None

        def hops(items, limit=8):
            out = []
            for h in (items if isinstance(items, list) else [])[:limit]:
                if isinstance(h, dict):
                    out.append({k: h[k] for k in ("pool", "in", "out")
                                if isinstance(h.get(k), str) and _HEX64.fullmatch(h[k])})
            return out
        intent = intent if isinstance(intent, dict) else {}
        return {"expected_out_mojos": pick_out,
                "price_impact_bps": num(intent.get("price_impact_bps")),
                "total_fee_bps": num(intent.get("total_fee_bps")),
                "route": hops(intent.get("route"))}

    def _forge_rate_addresses(self, chain: str) -> list:
        """This wallet's own standard addresses, for the router's fee ladder.
        Legacy addresses are left out: a fee proof cannot cover one, so an NFT
        there would only block the swap. Empty (public rate) if the scan is
        unavailable."""
        try:
            puzzle_hashes, _ = self._own_puzzle_hashes(chain)
        except Exception:  # noqa: BLE001 — pricing falls back to the public rate
            return []
        hrp = chia_sign.ADDRESS_PREFIX[chia.NETWORKS[chain]]
        return [chia_sign.address_for_puzzle_hash(bytes.fromhex(ph), hrp)
                for ph in puzzle_hashes[:len(puzzle_hashes) // 2][
                    :forge_mod.MAX_RATE_ADDRESSES]]

    def _forge_prove_rate(self, chain: str) -> None:
        """Prove to the configured router which addresses are this wallet's, so
        an approved swap settles at the fee its NFTs or tokens earn.

        Runs only for a swap the human approved. The text is written here
        (forge.fee_proof_message), signed as a CHIP-0002 message that cannot
        authorize a spend, and expires shortly after the swap's offer. Nothing
        is signed when the wallet earns no discount."""
        network = chia.NETWORKS[chain]
        base = forge_mod.responder_for(network, self.chia_cfg)
        master_sk = self._chia_master_sk(chain)
        payers, index_for_ph = self._own_puzzle_hashes(chain)
        index_for_key = {
            chia_sign.synthetic_pk(chia_sign.wallet_pk(master_sk, i)).hex(): i
            for i in sorted(set(index_for_ph.values()))}
        keys = forge_mod.holding_keys(base, list(index_for_key))
        if not keys:
            return
        message = forge_mod.fee_proof_message(
            network, keys, payers, int(time.time()) + self._forge_offer_ttl() + 600)
        signature = chia_sign.aggregate_signatures([
            chia_sign.sign_chip0002_message(
                chia_sign.synthetic_sk(
                    chia_sign.wallet_sk(master_sk, index_for_key[k])), message)
            for k in keys])
        forge_mod.register_fee_proof(base, message, keys, payers, signature.hex())

    def _forge_route(self, chain: str, asset_in: str, asset_out: str,
                     amount_in: int, approved: bool = False) -> tuple:
        """Quote from the configured router and size the best single-pool or
        split route for a wallet-built offer giving exactly amount_in (the
        router's /size: the payout less its fee). Returns (base, pick), where
        pick["amount_out"] is what the offer would ask for.

        A quote for a swap nobody has approved prices the wallet's fee
        discount on its word; ``approved`` proves it first."""
        network = chia.NETWORKS[chain]
        base = forge_mod.responder_for(network, self.chia_cfg)
        forge_mod.check_network(base, network)
        errors = []
        if approved:
            try:
                self._forge_prove_rate(chain)
            except forge_mod.ForgeError as e:
                # A wallet at the public rate needs no proof; one that does is
                # refused by the sizing below, and this says why.
                errors.append(f"fee proof: {e}")
        # The wallet's own addresses (public on chain) price the router fee at the
        # rate the settle lane will charge these coins.
        addresses = self._forge_rate_addresses(chain)
        answer = forge_mod.quote(base, asset_in, asset_out, amount_in, addresses=addresses)
        pick = forge_mod.pick_sized(base, answer, asset_in, asset_out, amount_in,
                                    addresses=addresses, preview=not approved,
                                    errors=errors)
        if pick is None:
            raise forge_mod.ForgeError(
                "no executable single-pool or split Forge route could be sized "
                f"for {amount_in} of {asset_in[:12]}… into {asset_out[:12]}…"
                + (f" ({'; '.join(dict.fromkeys(errors))[:600]})" if errors else ""))
        return base, pick

    def rt_forge_swap(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        need = {"chain", "asset_in", "asset_out", "amount_in_mojos",
                "min_amount_out_mojos", "fee_mojos"}
        if not fields.issubset(FORGE_SWAP_FIELDS) or not need.issubset(fields):
            return {"ok": False,
                    "error": "schema violation: forge_swap needs chain, "
                             "asset_in, asset_out, amount_in_mojos, "
                             "min_amount_out_mojos, fee_mojos (and nothing "
                             "else but purpose)"}
        chain = p["chain"]
        if chain not in chia.NETWORKS:
            return {"ok": False,
                    "error": f"forge_swap is Chia-only, got {chain!r}"}
        purpose = p.get("purpose", "")
        try:
            self._chia_offer_guards(p, chain, forge=True)
            give, give_id = self._forge_asset(p["asset_in"])
            take, take_id = self._forge_asset(p["asset_out"])
            if give == take:
                raise chia.SageError("asset_in and asset_out are the same")
            amount_in = p["amount_in_mojos"]
            min_out = p["min_amount_out_mojos"]
            for name, n in (("amount_in_mojos", amount_in),
                            ("min_amount_out_mojos", min_out)):
                if (isinstance(n, bool) or not isinstance(n, int) or n <= 0
                        or n > 2 ** 64 - 1):
                    raise chia.SageError(f"{name} must be a positive integer "
                                         "within uint64")
            fee = p["fee_mojos"]
            if fee == 0:
                # R3: a zero fee is refused whenever the mempool is full,
                # and a pool settlement is a large bundle.
                raise chia.SageError(
                    "fee_mojos must be positive: a Forge settlement needs "
                    "at least 5 mojos per unit of cost")
            if not isinstance(purpose, str) or len(purpose) > 500:
                raise chia.SageError("purpose must be text, at most 500 chars")
            self._forge_refuse_if_open(chain, give, take)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        try:
            base, pick = self._forge_route(chain, give_id, take_id, amount_in)
        except forge_mod.ForgeError as e:
            return {"ok": False, "error": str(e)}
        if pick["amount_out"] < min_out:
            return {"ok": False,
                    "error": f"the best Forge route pays {pick['amount_out']} "
                             f"now, below min_amount_out_mojos {min_out} — "
                             "nothing queued"}
        # The binding minimum is what the human approves: near the quote, and
        # never below what the requester asked for.
        try:
            floor = max(min_out, self._forge_floor(pick["amount_out"]))
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        # S2: the requested leg pays THIS wallet's own address.
        try:
            network = chia.NETWORKS[chain]
            puzzle_hashes, index_for_ph = self._own_puzzle_hashes(chain)
            recv, receive_ph = self._resolve_receive_address(
                network, None, puzzle_hashes, index_for_ph)
        except chia_sign.ChiaSignError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "forge_swap", "chain": chain,
                  "offered": [{"asset": give, "amount_mojos": amount_in}],
                  "requested": [{"asset": take, "amount_mojos": floor}],
                  "fee_mojos": fee, "purpose": purpose,
                  "receive_address": recv, "_receive_ph": receive_ph.hex(),
                  # What the human is shown beside the bounds: the router in
                  # the daemon's own config and what its quote said. Execution
                  # quotes again and holds only the approved bounds above.
                  "_forge": dict(self._forge_display(pick["intent"],
                                                     pick["amount_out"]),
                                 responder=base, network=network,
                                 requester_min_out_mojos=min_out,
                                 quoted_at=int(time.time()))}
        entries = self._velocity_entries(params)
        return self._run_fund_intent(params, muse_id, entries, "forge_swap")

    def rt_forge_status(self, p: dict, muse_id: str) -> dict:
        """Read-only: has an approved Forge swap landed? `confirmed` is the
        wallet's own proof: Sage shows the swap's offer `completed`, i.e. its
        reserved coins were spent by a bundle that paid what the offer asks (a
        cancel reads `cancelled`). For a relay-transport offer the same proof
        comes from the relay (see _forge_status_relay): maker coins spent AND
        the CAT payout present at the offer's payout puzzle hash. Spent pool
        coins alone could be another trader's swap, so the router's pool
        check is reported beside it, as information only: on a live testnet11
        split (2026-10-17) the trade landed, paid exactly, and the router's
        watch still named an unspent coin."""
        if not set(p).issubset(FORGE_STATUS_FIELDS) or not {"chain", "offer_id"} <= set(p):
            return {"ok": False,
                    "error": "schema violation: forge_status needs chain, "
                             "offer_id and the watch the swap returned"}
        chain, offer_id, watch = p["chain"], p["offer_id"], p.get("watch")
        if chain not in chia.NETWORKS or not isinstance(offer_id, str):
            return {"ok": False, "error": "forge_status needs a Chia chain and "
                                          "the offer_id the swap returned"}
        tips = {"tips_spent": False, "proof": None, "detail": None}
        if isinstance(watch, dict):
            try:
                base = forge_mod.responder_for(chia.NETWORKS[chain], self.chia_cfg)
                tips = forge_mod.status(base, watch)
            except forge_mod.ForgeError as e:
                tips = {"tips_spent": False, "proof": None, "detail": str(e)}
        # A locally stored relay-transport offer proves itself from the
        # relay; Sage is never consulted for it.
        rec = self._offer_load(offer_id)
        if rec is not None and rec.get("transport") == "forge-relay":
            return self._forge_status_relay(rec, chain, offer_id, tips)
        try:
            rpc, _, _ = self._chia_sage_rpc(chain)
            record = rpc.get_offer(offer_id)
        except chia.SageError as e:
            return {"ok": False, "error": f"offer {offer_id}: {e}"}
        offer_status = record.get("status") if isinstance(record, dict) else None
        confirmed = offer_status == "completed"
        if offer_status in ("completed", "cancelled", "expired"):
            self._forge_mark_settled(offer_id)
        return {"ok": True, "confirmed": confirmed, "offer_status": offer_status,
                "pool_tips_spent": tips["tips_spent"], "proof": tips["proof"],
                "detail": tips["detail"]}

    def _forge_status_relay(self, rec: dict, chain: str, offer_id: str,
                            tips: dict) -> dict:
        """forge_status for a relay-transport Forge offer.

        The wallet's own proof, from the relay alone: the offer is
        ``completed`` only when (a) every maker coin was spent in one
        block AND (b) that same block created a coin of exactly the
        sized ask at the payout puzzle hash (the receive hash for a
        native ask, the CAT outer puzzle over it for a CAT ask).  The
        maker spends assert
        that payment, so a settle always puts both in one block; an
        earlier or later payment to the same address proves nothing.
        Maker coins spent without that payout
        proof read ``spent_unproven`` and the offer stays open — a
        cancel also spends a maker coin, and spent pool tips alone
        could be another trader's swap.  ``cancelled`` / ``expired``
        are read from the local record and the chain together.
        """
        from spellbook import chia_relay
        out = {"ok": True, "confirmed": False, "offer_status": "pending",
               "pool_tips_spent": tips["tips_spent"], "proof": tips["proof"],
               "detail": tips["detail"]}
        if rec.get("chain") != chain:
            return {"ok": False,
                    "error": f"offer {offer_id} belongs to {rec.get('chain')}, "
                             f"not {chain}"}
        if rec.get("status") == "cancelled":
            self._forge_mark_settled(offer_id)
            out["offer_status"] = "cancelled"
            return out
        if rec.get("status") == "completed":
            self._forge_mark_settled(offer_id)
            out["confirmed"] = True
            out["offer_status"] = "completed"
            return out
        try:
            rpc = self._chia_relay_rpc(chia.NETWORKS[chain])
            maker_ids = [mc["coin_id"] for mc in rec.get("maker_coins") or []]
            if not maker_ids:
                return {"ok": False,
                        "error": f"offer {offer_id}: stored record names no "
                                 "maker coins — cannot prove its status"}
            states = self._read_coin_ids(chain, maker_ids)
            by_id = {c.get("coin_id"): c for c in states.get("coins") or []}
            missing = [cid for cid in maker_ids if cid not in by_id]
            if missing:
                return {"ok": False,
                        "error": f"offer {offer_id}: the relay does not know "
                                 f"maker coin {missing[0][:16]}… — cannot "
                                 "prove its status"}
            heights = [by_id[cid].get("spent_height") for cid in maker_ids]
            ask = sum(m for a, m in rec.get("requested") or [])
            payout_ph = rec.get("payout_ph") or rec.get("cat_payout_ph")
            paid = False
            if (payout_ph and ask > 0 and heights[0] is not None
                    and len(set(heights)) == 1):
                paid = any(int(c.get("amount_mojos", 0)) == ask
                           and c.get("created_height") == heights[0]
                           for c in self._read_coins(chain, [payout_ph]))
        except chia_relay.RelayError as e:
            return {"ok": False, "error": f"offer {offer_id}: {e}"}
        if paid:
            self._offer_mark(offer_id, "completed", {})
            self._forge_mark_settled(offer_id)
            out["confirmed"] = True
            out["offer_status"] = "completed"
            return out
        if any(h is not None for h in heights):
            out["offer_status"] = "spent_unproven"
            return out
        expires = int(rec.get("expires_at_second") or 0)
        if expires and int(time.time()) >= expires:
            self._offer_mark(offer_id, "expired", {})
            self._forge_mark_settled(offer_id)
            out["offer_status"] = "expired"
            return out
        return out

    def _execute_forge_swap(self, params: dict) -> dict:
        """Execute an approved Forge swap.

        Before the offer exists, every refusal is clean: guards and bounds;
        no open offer for the pair; a fresh quote from the router in the
        CURRENT config, which must be the router the human saw and must still
        pay at least the approved minimum. After the offer is made (Sage,
        or locally on the relay transport — own coins, own payee, short
        protocol expiry), nothing short of a proven settle is a clean
        failure: the offer is recorded open and any other outcome is
        BroadcastUnknown — velocity consumed, never resent (R6, R9).
        """
        chain = params["chain"]
        self._chia_offer_guards(params, chain, forge=True)
        offered = _validate_offer_legs(params["offered"], "offered")
        requested = _validate_offer_legs(params["requested"], "requested")
        if len(offered) != 1 or len(requested) != 1:
            raise chia.SageError("forge_swap gives one leg and takes one")
        (give, amount_in), (take, min_out) = offered[0], requested[0]
        _, give_id = self._forge_asset(give)
        _, take_id = self._forge_asset(take)
        fee = params.get("fee_mojos", 0)
        approved_on = (params.get("_forge") or {}).get("responder")
        # Checked again here: an item queued by an older version still holds
        # the requester's own minimum.
        min_out = max(min_out, self._forge_floor(
            (params.get("_forge") or {}).get("expected_out_mojos")))
        self._forge_refuse_if_open(chain, give, take)
        try:
            base, pick = self._forge_route(chain, give_id, take_id, amount_in,
                                           approved=True)
        except forge_mod.ForgeError as e:
            raise chia.SageError(f"forge_swap: {e}") from e
        if base != approved_on:
            raise chia.SageError(
                f"forge_swap: the configured Forge router is now {base}, not "
                f"the {approved_on} this swap was approved on — re-request")
        amount_out = pick["amount_out"]
        if amount_out < min_out:
            raise chia.SageError(
                f"forge_swap: the route now pays {amount_out}, below the "
                f"approved minimum {min_out} — nothing was signed")
        expires = int(time.time()) + self._forge_offer_ttl()
        if self._forge_offer_transport() == "relay":
            # Relay transport: the daemon builds and signs the offer
            # locally from relay coin state — Sage is never consulted.
            # A refusal here is clean: the offer does not exist yet and
            # nothing has left the machine.
            offer_id, offer = self._make_forge_offer_relay(
                chain, give, take, amount_in, amount_out, fee, expires,
                params)
        else:
            rpc, _, _ = self._chia_sage_rpc(chain)
            self._check_offer_balances(rpc, offered, fee)
            made = rpc.make_offer(
                [{"asset": give, "amount_mojos": amount_in}],
                [{"asset": take, "amount_mojos": amount_out}],
                fee_mojos=fee, receive_address=params.get("receive_address"),
                expires_at_second=expires)
            offer_id, offer = made["offer_id"], made["offer"]
        self._in_flight = offer_id
        # From here the offer exists and is about to leave the machine.
        self._forge_mark_open(offer_id, chain, give, take, expires)
        open_note = (f"offer {offer_id} may still be filled by whoever holds "
                     f"it until {expires} (unix); it is recorded open, so this "
                     "pair waits until it expires, forge_status shows it "
                     "settled, or offer_cancel cancels it on chain")

        def unknown(msg, txid=None, watch=None):
            err = chia.BroadcastUnknown(txid or offer_id, f"forge_swap: {msg} — {open_note}")
            err.watch = watch
            return err

        body = pick["settlement_body"]
        body = dict(body, offer=offer)
        try:
            rehearsal = forge_mod.settle(base, body, dry_run=True)
            result = rehearsal.get("result")
            cost = result.get("cost") if isinstance(result, dict) else None
            if (isinstance(cost, int) and not isinstance(cost, bool)
                    and cost > 0 and fee < 5 * cost):
                raise forge_mod.ForgeError(
                    f"fee {fee} is under the node's floor for this settlement "
                    f"(5 x cost {cost} = {5 * cost}); re-request with a higher "
                    "fee_mojos once this offer is closed")
            live = forge_mod.settle(base, body, dry_run=False)
        except forge_mod.ForgeAmbiguous as e:
            raise unknown(str(e), e.transaction_id, e.watch) from e
        except forge_mod.ForgeError as e:
            raise unknown(str(e)) from e
        except Exception as e:  # noqa: BLE001 — the offer has left: never a clean failure
            raise unknown(f"unexpected answer from the Forge router: {e!r}") from e
        return {"submitted": True, "tx_hash": live["transaction_id"],
                "offer_id": offer_id, "watch": live.get("watch"),
                "amount_out_mojos": amount_out,
                "note": "settled through the Forge; in the mempool — poll "
                        "forge_status with offer_id and watch until confirmed"}

    def rt_offer_take(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(OFFER_TAKE_FIELDS) or "chain" not in p
                or not p.get("offer")):
            return {"ok": False,
                    "error": "schema violation: offer_take needs chain, offer"}
        chain = p["chain"]
        if chain not in chia.NETWORKS:
            return {"ok": False,
                    "error": f"offer_take is Chia-only, got {chain!r}"}
        if not isinstance(p["offer"], str):
            return {"ok": False, "error": "offer must be the offer string"}
        try:
            self._chia_offer_guards(p, chain)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        # Native-parseable (XCH-only) offers take the native path — the
        # offer string decodes locally, funding is checked via the relay,
        # and Sage is never consulted. Anything else keeps the Sage flow.
        native = self._rt_offer_take_native(p, chain, muse_id)
        if native is not None:
            return native
        try:
            # Decode the offer now so policy sees real legs and the human
            # sees real terms in the queue — never an opaque string alone.
            rpc, _, _ = self._chia_sage_rpc(chain)
            seen = rpc.view_offer(p["offer"])
            if seen.get("status") not in ("pending", "active"):
                raise chia.SageError(
                    "offer is not takeable "
                    f"(status {seen.get('status')!r})")
            summary = seen.get("offer") or {}
            give = _summary_legs(summary, "taker")
            get = _summary_legs(summary, "maker")
            self._check_offer_balances(
                rpc, give, p.get("fee_mojos", 0))
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "offer_take", "chain": chain,
                  "offer": p["offer"],
                  "fee_mojos": p.get("fee_mojos", 0),
                  "purpose": p.get("purpose", ""),
                  "_give": [{"asset": a, "amount_mojos": m} for a, m in give],
                  "_get": [{"asset": a, "amount_mojos": m} for a, m in get]}
        entries = self._velocity_entries(params)
        return self._run_fund_intent(params, muse_id, entries, "offer_take")

    def rt_offer_cancel(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(OFFER_CANCEL_FIELDS) or "chain" not in p
                or ("offer_id" not in p and "offer_ids" not in p)):
            return {"ok": False,
                    "error": "schema violation: offer_cancel needs chain and "
                             "offer_id or offer_ids"}
        chain = p["chain"]
        if chain not in chia.NETWORKS:
            return {"ok": False,
                    "error": f"offer_cancel is Chia-only, got {chain!r}"}
        ids = p.get("offer_ids") or [p.get("offer_id")]
        if (not isinstance(ids, list) or not ids
                or not all(isinstance(i, str) and i for i in ids)):
            return {"ok": False, "error": "offer_id(s) must be non-empty strings"}
        try:
            self._chia_offer_guards(p, chain)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        # Offers made on the native path cancel on the native path — the
        # local store (not Sage) is the source of truth for our offers.
        # Anything else keeps the Sage flow.
        native = self._rt_offer_cancel_native(p, chain, ids, muse_id)
        if native is not None:
            return native
        try:
            # Confirm each offer is ours and still open, so the human
            # approves a real cancellation with real terms attached.
            rpc, _, _ = self._chia_sage_rpc(chain)
            offered_all = []
            for oid in ids:
                rec = rpc.get_offer(oid)
                if not rec or rec.get("status") not in ("pending", "active"):
                    raise chia.SageError(
                        f"offer {oid[:16]}… is not open "
                        f"(status {(rec or {}).get('status')!r}) — refusing")
                legs = _summary_legs(rec.get("summary") or {}, "maker")
                offered_all.append({"offer_id": oid, "offered": [
                    {"asset": a, "amount_mojos": m} for a, m in legs]})
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "offer_cancel", "chain": chain,
                  "offer_ids": list(ids),
                  "fee_mojos": p.get("fee_mojos", 0),
                  "purpose": p.get("purpose", ""),
                  "_offered": offered_all}
        # Cancel is fund-preserving (coins return to the wallet) but
        # irreversible UX — it always queues for a human, no amount policy.
        canon = json.dumps(params, sort_keys=True).encode()
        qid = str(self.next_qid); self.next_qid += 1
        self.queue[qid] = {"params": params, "muse_id": muse_id,
                           "queued_at": time.time()}
        self._save_queue()
        self.ledger.append(muse_id, canon, None, f"queued:{qid}")
        return {"ok": True, "decision": "queued", "queue_id": qid,
                "reason": "offer cancellation always requires human approval"}

    # --------------------------------- full Sage wallet surface: intents

    def _req_tx_guards(self, p: dict, chain: str):
        """Request-time guards shared by every Sage-transaction intent.

        Returns None on success, or an error dict. Mainnet-without-flag
        and missing-seed refuse exactly like the transfer/offer paths;
        fee_mojos must be a non-negative integer.
        """
        if chain not in chia.NETWORKS:
            return {"ok": False,
                    "error": f"Chia-only intent, got chain {chain!r}"}
        try:
            self._chia_offer_guards(p, chain)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        return None

    def _queue_tx_intent(self, params: dict, muse_id: str, intent: str):
        """Queue-or-execute a validated Sage-transaction intent.

        Velocity legs come from _velocity_entries(params) — one source of
        truth shared with the post-execution recording.
        """
        return self._run_fund_intent(params, muse_id,
                                     self._velocity_entries(params), intent)

    @staticmethod
    def _fee_of(p: dict) -> int:
        fee = p.get("fee_mojos", 0)
        if not isinstance(fee, int) or fee < 0:
            raise chia.SageError("fee_mojos must be a non-negative integer")
        return fee

    def rt_nft_mint(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(NFT_MINT_FIELDS) or "chain" not in p
                or "mints" not in p or "did_id" not in p):
            return {"ok": False,
                    "error": "schema violation: nft_mint needs chain, "
                             "mints[], did_id"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            mints = p["mints"]
            if not isinstance(mints, list) or not mints:
                raise chia.SageError("mints must be a non-empty list")
            for m in mints:
                self._validate_nft_mint(m)
            did_id = p["did_id"]
            if not (isinstance(did_id, str)
                    and did_id.startswith("did:chia:1")):
                raise chia.SageError(
                    "did_id must be a did:chia:1… minter DID id")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "nft_mint", "chain": p["chain"],
                  "mints": mints, "did_id": did_id,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "nft_mint")

    def rt_nft_assign_did(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(NFT_ASSIGN_DID_FIELDS) or "chain" not in p
                or "nft_ids" not in p):
            return {"ok": False,
                    "error": "schema violation: nft_assign_did needs chain, "
                             "nft_ids[]"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = p["nft_ids"]
            if not isinstance(ids, list) or not ids or not all(
                    isinstance(i, str) and (
                        i.startswith("nft1") or _HEX64.fullmatch(i))
                    for i in ids):
                raise chia.SageError(
                    "nft_ids must be a non-empty list of nft1 or 64-hex ids")
            did_id = p.get("did_id")
            if did_id is not None and not (
                    isinstance(did_id, str)
                    and did_id.startswith("did:chia:1")):
                raise chia.SageError(
                    "did_id must be a did:chia:1… address or null "
                    "(null unassigns)")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "nft_assign_did", "chain": p["chain"],
                  "nft_ids": list(ids), "did_id": did_id,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "nft_assign_did")

    def rt_did_create(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(DID_CREATE_FIELDS) or "chain" not in p
                or "name" not in p):
            return {"ok": False,
                    "error": "schema violation: did_create needs chain, name"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            name = p["name"]
            if not isinstance(name, str) or not name:
                raise chia.SageError("name must be a non-empty string")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "did_create", "chain": p["chain"], "name": name,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "did_create")

    def rt_did_transfer(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(DID_TRANSFER_FIELDS) or "chain" not in p
                or "did_ids" not in p or "destination" not in p):
            return {"ok": False,
                    "error": "schema violation: did_transfer needs chain, "
                             "did_ids[], destination"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_did_ids(p)
            dest = p["destination"]
            if not isinstance(dest, str) or not dest:
                raise chia.SageError(
                    "destination must be a non-empty string")
            claw = p.get("clawback_at")
            if claw is not None and (
                    not isinstance(claw, int) or claw <= 0):
                raise chia.SageError(
                    "clawback_at must be a positive unix timestamp")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "did_transfer", "chain": p["chain"],
                  "did_ids": ids, "destination": dest,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        if claw is not None:
            params["clawback_at"] = claw
        return self._queue_tx_intent(params, muse_id, "did_transfer")

    def rt_did_normalize(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(DID_NORMALIZE_FIELDS) or "chain" not in p
                or "did_ids" not in p):
            return {"ok": False,
                    "error": "schema violation: did_normalize needs chain, "
                             "did_ids[]"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_did_ids(p)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "did_normalize", "chain": p["chain"],
                  "did_ids": ids, "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "did_normalize")

    def rt_option_mint(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(OPTION_MINT_FIELDS) or "chain" not in p
                or "expiration_seconds" not in p or "underlying" not in p
                or "strike" not in p):
            return {"ok": False,
                    "error": "schema violation: option_mint needs chain, "
                             "expiration_seconds, underlying, strike"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            exp = p["expiration_seconds"]
            if not isinstance(exp, int) or exp <= 0:
                raise chia.SageError(
                    "expiration_seconds must be a positive unix timestamp")
            legs = {}
            for key in ("underlying", "strike"):
                leg = p[key]
                if not isinstance(leg, dict):
                    raise chia.SageError(f"{key} must be an object")
                aid = leg.get("asset_id")
                amt = leg.get("amount")
                if aid is not None and not _HEX64.fullmatch(str(aid)):
                    raise chia.SageError(
                        f"{key}.asset_id must be a 64-hex CAT id or null "
                        "(null = XCH)")
                if not isinstance(amt, int) or amt <= 0:
                    raise chia.SageError(
                        f"{key}.amount must be a positive integer")
                legs[key] = {"asset_id": str(aid).lower() if aid else None,
                             "amount": amt}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "option_mint", "chain": p["chain"],
                  "expiration_seconds": exp,
                  "underlying": legs["underlying"],
                  "strike": legs["strike"],
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "option_mint")

    def rt_option_transfer(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(OPTION_TRANSFER_FIELDS) or "chain" not in p
                or "option_ids" not in p or "destination" not in p):
            return {"ok": False,
                    "error": "schema violation: option_transfer needs chain, "
                             "option_ids[], destination"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_option_ids(p)
            dest = p["destination"]
            if not isinstance(dest, str) or not dest:
                raise chia.SageError(
                    "destination must be a non-empty string")
            claw = p.get("clawback_at")
            if claw is not None and (
                    not isinstance(claw, int) or claw <= 0):
                raise chia.SageError(
                    "clawback_at must be a positive unix timestamp")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "option_transfer", "chain": p["chain"],
                  "option_ids": ids, "destination": dest,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        if claw is not None:
            params["clawback_at"] = claw
        return self._queue_tx_intent(params, muse_id, "option_transfer")

    def rt_option_exercise(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(OPTION_EXERCISE_FIELDS) or "chain" not in p
                or "option_ids" not in p):
            return {"ok": False,
                    "error": "schema violation: option_exercise needs chain, "
                             "option_ids[]"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_option_ids(p)
            # Exercising pays each option's strike to its creator. Read the
            # strike (asset + amount) from Sage now so policy judges it as
            # a give leg and the human sees it in the queue; execution
            # re-reads and refuses on any change.
            rpc, _, _ = self._chia_sage_rpc(p["chain"])
            strike = self._option_strike_legs(rpc, ids)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "option_exercise", "chain": p["chain"],
                  "option_ids": ids, "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", ""),
                  "_strike": [{"asset": a, "amount_mojos": m}
                              for a, m in strike]}
        return self._queue_tx_intent(params, muse_id, "option_exercise")

    @staticmethod
    def _option_strike_legs(rpc, option_ids: list) -> list:
        """[(asset, amount)] the wallet pays to exercise `option_ids`,
        merged per asset, from Sage's OptionRecord (strike_asset,
        strike_amount). Every option must be in this wallet; a strike in
        anything but XCH or a CAT is refused (policy cannot price it)."""
        by_id = {}
        for o in rpc.get_options(offset=0, limit=1000):
            if isinstance(o, dict) and o.get("launcher_id"):
                by_id[str(o["launcher_id"])] = o
        legs = []
        for oid in option_ids:
            rec = by_id.get(oid)
            if rec is None:
                raise chia.SageError(
                    f"option {oid[:16]}… is not in this wallet — refusing")
            sa = rec.get("strike_asset") or {}
            kind = sa.get("kind") or "token"
            if kind != "token":
                raise chia.SageError(
                    f"option {oid[:16]}… strike is a {kind!r} asset — "
                    "refusing (only XCH/CAT strikes are supported)")
            aid = sa.get("asset_id")
            asset = "native" if not aid else str(aid).lower()
            if asset != "native" and not _HEX64.fullmatch(asset):
                raise chia.SageError(
                    f"option {oid[:16]}… has a malformed strike asset id")
            try:
                amount = chia.amount_to_int(rec.get("strike_amount"))
            except chia.SageError as e:
                raise chia.SageError(
                    f"option {oid[:16]}… has a bad strike amount: {e}") from e
            if amount <= 0:
                raise chia.SageError(
                    f"option {oid[:16]}… reports a non-positive strike")
            legs.append((asset, amount))
        return _merge_legs(legs)

    def rt_cat_issue(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(CAT_ISSUE_FIELDS) or "chain" not in p
                or "name" not in p or "ticker" not in p
                or "amount_mojos" not in p):
            return {"ok": False,
                    "error": "schema violation: cat_issue needs chain, name, "
                             "ticker, amount_mojos"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            name, ticker = p["name"], p["ticker"]
            amount = p["amount_mojos"]
            if not isinstance(name, str) or not name:
                raise chia.SageError("name must be a non-empty string")
            if not isinstance(ticker, str) or not ticker:
                raise chia.SageError("ticker must be a non-empty string")
            if not isinstance(amount, int) or amount <= 0:
                raise chia.SageError(
                    "amount_mojos must be a positive integer")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        # Token issuance: the six-gate rule applies. The queued intent
        # carries the full terms (name/ticker/amount) for the human, and
        # nothing executes without BOTH their queue approval AND the
        # separately-opened mint gate (mint_gate.json, six attestations).
        params = {"intent": "cat_issue", "chain": p["chain"],
                  "name": name, "ticker": ticker,
                  "amount_mojos": amount,
                  "revocable": bool(p.get("revocable", False)),
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "cat_issue")

    def rt_clawback_finalize(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(CLAWBACK_FIELDS) or "chain" not in p
                or "coin_ids" not in p):
            return {"ok": False,
                    "error": "schema violation: clawback_finalize needs "
                             "chain, coin_ids[]"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_coin_ids(p)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "clawback_finalize", "chain": p["chain"],
                  "coin_ids": ids, "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "clawback_finalize")

    def rt_coin_combine(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(COIN_COMBINE_FIELDS) or "chain" not in p
                or "coin_ids" not in p):
            return {"ok": False,
                    "error": "schema violation: coin_combine needs chain, "
                             "coin_ids[]"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_coin_ids(p)
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "coin_combine", "chain": p["chain"],
                  "coin_ids": ids, "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "coin_combine")

    def rt_coin_split(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(COIN_SPLIT_FIELDS) or "chain" not in p
                or "coin_ids" not in p or "output_count" not in p):
            return {"ok": False,
                    "error": "schema violation: coin_split needs chain, "
                             "coin_ids[], output_count"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            ids = self._validated_coin_ids(p)
            n = p["output_count"]
            if not isinstance(n, int) or n < 2:
                raise chia.SageError("output_count must be an integer >= 2")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "coin_split", "chain": p["chain"],
                  "coin_ids": ids, "output_count": n,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "coin_split")

    def rt_coin_autocombine(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(COIN_AUTOCOMBINE_FIELDS) or "chain" not in p
                or "max_coins" not in p):
            return {"ok": False,
                    "error": "schema violation: coin_autocombine needs chain, "
                             "max_coins"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            asset = p.get("asset", "native")
            if asset != "native" and not _HEX64.fullmatch(str(asset or "")):
                raise chia.SageError(
                    "asset must be 'native' or a 64-hex CAT id")
            max_coins = p["max_coins"]
            if not isinstance(max_coins, int) or max_coins < 2:
                raise chia.SageError("max_coins must be an integer >= 2")
            mca = p.get("max_coin_amount")
            if mca is not None and (
                    not isinstance(mca, int) or mca <= 0):
                raise chia.SageError(
                    "max_coin_amount must be a positive integer")
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "coin_autocombine", "chain": p["chain"],
                  "asset": asset if asset == "native" else str(asset).lower(),
                  "max_coins": max_coins,
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        if mca is not None:
            params["max_coin_amount"] = mca
        return self._queue_tx_intent(params, muse_id, "coin_autocombine")

    def rt_bulk_send(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(BULK_SEND_FIELDS) or "chain" not in p
                or "addresses" not in p or "amount_mojos" not in p):
            return {"ok": False,
                    "error": "schema violation: bulk_send needs chain, "
                             "addresses[], amount_mojos"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            kind, ref = chia_asset_kind(p.get("asset", "native"))
            if kind == "nft":
                raise chia.SageError(
                    "bulk_send does not support NFT assets")
            addrs = p["addresses"]
            amount = p["amount_mojos"]
            if not isinstance(addrs, list) or not addrs or not all(
                    isinstance(a, str) and a for a in addrs):
                raise chia.SageError(
                    "addresses must be a non-empty list of address strings")
            if not isinstance(amount, int) or amount <= 0:
                raise chia.SageError(
                    "amount_mojos must be a positive integer")
            memos = p.get("memos") or []
            if not isinstance(memos, list):
                raise chia.SageError("memos must be a list")
            asset = "native" if kind == "native" else ref
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "bulk_send", "chain": p["chain"],
                  "asset": asset, "addresses": list(addrs),
                  "amount_mojos": amount, "memos": list(memos),
                  "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "bulk_send")

    def rt_multi_send(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(MULTI_SEND_FIELDS) or "chain" not in p
                or "payments" not in p):
            return {"ok": False,
                    "error": "schema violation: multi_send needs chain, "
                             "payments[]"}
        err = self._req_tx_guards(p, p["chain"])
        if err:
            return err
        try:
            pays = p["payments"]
            if not isinstance(pays, list) or not pays:
                raise chia.SageError("payments must be a non-empty list")
            norm = []
            for pay in pays:
                if not isinstance(pay, dict):
                    raise chia.SageError("each payment must be an object")
                aid = pay.get("asset_id")
                amt = pay.get("amount")
                addr = pay.get("address")
                if aid is not None and not _HEX64.fullmatch(str(aid)):
                    raise chia.SageError(
                        f"bad payment asset_id {aid!r}: 64-hex or null")
                if not isinstance(amt, int) or amt <= 0:
                    raise chia.SageError(
                        "each payment amount must be a positive integer")
                if not isinstance(addr, str) or not addr:
                    raise chia.SageError(
                        "each payment needs a non-empty address")
                memos = pay.get("memos") or []
                if not isinstance(memos, list):
                    raise chia.SageError("payment memos must be a list")
                norm.append({"asset_id": str(aid).lower() if aid else None,
                             "address": addr, "amount": amt,
                             "memos": list(memos)})
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}
        params = {"intent": "multi_send", "chain": p["chain"],
                  "payments": norm, "fee_mojos": self._fee_of(p),
                  "purpose": p.get("purpose", "")}
        return self._queue_tx_intent(params, muse_id, "multi_send")

    def _sign_ref_canonical(self, params: dict) -> str:
        """Canonical params digest a sign ref binds (excludes the ref itself)."""
        sub = {k: v for k, v in params.items() if k != "human_approval_ref"}
        return hashlib.sha256(
            json.dumps(sub, sort_keys=True).encode()).hexdigest()

    def _mint_sign_ref(self, params: dict) -> str:
        """Mint a daemon-issued approval ref for message_sign params.

        Approve-token route only. Binds the exact canonical params, 5-minute
        expiry, single-use. The HMAC secret is per-process and never leaves
        the daemon, so a ref cannot be forged by a request-token holder.
        """
        exp = int(time.time()) + 300
        phash = self._sign_ref_canonical(params)
        body = f"{exp}.{phash}"
        sig = hmac.new(self._sign_ref_secret, body.encode(),
                       hashlib.sha256).hexdigest()
        return f"sr1.{body}.{sig}"

    def _verify_sign_ref(self, ref: str, params: dict) -> bool:
        """Verify a daemon-issued sign ref against the request params.

        Fails closed: any malformed, expired, reused, forged, or
        param-mismatched ref returns False (caller queues normally).
        """
        try:
            parts = ref.split(".")
            if len(parts) != 4 or parts[0] != "sr1":
                return False
            _, exp_s, phash, sig = parts
            if int(exp_s) < int(time.time()):
                return False
            body = f"{exp_s}.{phash}"
            expect = hmac.new(self._sign_ref_secret, body.encode(),
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expect, sig):
                return False
            if phash != self._sign_ref_canonical(params):
                return False
            if ref in self._used_sign_refs:
                return False
            self._used_sign_refs.add(ref)
            return True
        except (ValueError, TypeError):
            return False

    def rt_message_sign(self, p: dict, muse_id: str) -> dict:
        fields = set(p)
        if (not fields.issubset(MESSAGE_SIGN_FIELDS) or "chain" not in p
                or "message" not in p):
            return {"ok": False,
                    "error": "schema violation: message_sign needs chain, "
                             "message, and address or public_key"}
        # message_sign is off-chain: a fee is meaningless. The blessed
        # client always sends fee_mojos=0 (via _tx_params), so the field is
        # accepted — but any nonzero value means the caller misunderstands
        # the intent shape, and it is refused rather than silently dropped.
        if p.get("fee_mojos", 0) != 0:
            return {"ok": False,
                    "error": "schema violation: message_sign is off-chain, "
                             "fee_mojos must be 0 if present"}
        chain = p["chain"]
        # Chain-family gating for sign_type (first layer; execution
        # re-checks membership): EVM signs personal (EIP-191) or typed_data
        # (EIP-712); Chia and Solana sign plain messages. Unknown families
        # and unknown chains fail closed here.
        if chain.startswith("evm-"):
            if chain not in evm.CHAINS:
                return {"ok": False, "error":
                        f"schema violation: unknown EVM chain {chain!r}"}
            allowed = {"personal", "typed_data"}
        elif chain.startswith("solana-"):
            if chain not in solana_mod.NETWORKS:
                return {"ok": False, "error":
                        f"schema violation: unknown Solana chain {chain!r}"}
            allowed = {"plain"}
            # Same network-mismatch rule as the spend path: a devnet-
            # configured daemon asked to sign for mainnet-beta (or vice
            # versa) refuses — the KDF label (and keypair) is per-chain.
            try:
                active = self._active_solana_chain()
            except solana_mod.SolanaError as e:
                return {"ok": False, "error": str(e)}
            if chain != active:
                return {"ok": False, "error":
                        f"network mismatch: daemon is configured for "
                        f"{active}, refusing {chain!r}"}
        elif chain.startswith("chia-"):
            if chain not in chia.NETWORKS:
                return {"ok": False, "error":
                        f"schema violation: unknown Chia chain {chain!r}"}
            allowed = {"plain"}
        else:
            return {"ok": False, "error":
                    "schema violation: message_sign needs a chia-*, evm-*, "
                    f"or solana-* chain, got {chain!r}"}
        # Absent sign_type keeps the v1 default (plain) for backward
        # compatibility; a present-but-invalid value is a schema violation.
        sign_type = p.get("sign_type", "plain")
        if sign_type not in allowed:
            return {"ok": False, "error":
                    f"schema violation: sign_type {sign_type!r} not allowed "
                    f"for chain {chain!r}"}
        try:
            message = p["message"]
            addr = p.get("address")
            pkey = p.get("public_key")
            if not isinstance(message, str) or not message:
                raise chia.SageError("message must be a non-empty string")
            if sign_type == "typed_data":
                # Refuse now what execution would refuse, before a human
                # spends an approval on it.
                self._checked_typed_data(chain, message)
            if addr and pkey:
                raise chia.SageError(
                    "message_sign takes address OR public_key, not both")
            if addr is not None and not isinstance(addr, str):
                raise chia.SageError("address must be a string")
            if pkey is not None and not isinstance(pkey, str):
                raise chia.SageError("public_key must be a string")
            if not addr and not pkey:
                raise chia.SageError(
                    "message_sign needs address or public_key")
        except (chia.SageError, evm.EvmError) as e:
            return {"ok": False, "error": str(e)}
        # Chia request-time guards (mainnet flag, seed, fee) — unchanged.
        if chain in chia.NETWORKS:
            err = self._req_tx_guards(p, p["chain"])
            if err:
                return err
        params = {"intent": "message_sign", "chain": p["chain"],
                  "message": message, "sign_type": sign_type,
                  "purpose": p.get("purpose", "")}
        if addr:
            params["address"] = addr
        if pkey:
            params["public_key"] = pkey
        # A signature is a capability even though no funds move: it always
        # queues for a human, no amount policy. The approved message and
        # signing identity are re-verified at execution.
        # f-01: a human_approval_ref executes immediately ONLY when it is a
        # daemon-issued signed ref (minted via the approve-token-only
        # mint_sign_ref route) that verifies against these exact params.
        # A self-asserted ref fails closed: it is ignored and the request
        # queues normally. The request token alone can never authorize a
        # signature.
        approval_ref = p.get("human_approval_ref")
        if (approval_ref and isinstance(approval_ref, str)
                and self._verify_sign_ref(approval_ref.strip(), params)):
            try:
                result = self._execute_message_sign(params)
            except Exception as e:
                return {"ok": False, "error": f"message_sign execution failed: {e}"}
            canon = json.dumps(params, sort_keys=True).encode()
            self.ledger.append(muse_id, canon, None,
                               "chat-approved:verified-ref")
            result["human_approval_ref"] = approval_ref.strip()
            result["note"] = (result.get("note", "") +
                              " [human approved via verified daemon ref]")
            return {"ok": True, "decision": "executed", **result}
        canon = json.dumps(params, sort_keys=True).encode()
        qid = str(self.next_qid); self.next_qid += 1
        self.queue[qid] = {"params": params, "muse_id": muse_id,
                           "queued_at": time.time()}
        self._save_queue()
        self.ledger.append(muse_id, canon, None, f"queued:{qid}")
        return {"ok": True, "decision": "queued", "queue_id": qid,
                "reason": "message signing always requires human approval"}

    def rt_mint_sign_ref(self, p: dict, muse_id: str) -> dict:
        """Mint a daemon-issued approval ref for a message_sign request.

        Approve-token only. The human's tooling calls this after the human
        approves in chat/conversation; the returned ref is single-use,
        expires in 5 minutes, and binds the exact params. The agent then
        presents it as human_approval_ref to execute immediately.
        A self-asserted string can never mint a valid ref.
        """
        p = p or {}
        # Canonicalize exactly as rt_message_sign will, so the ref binds.
        for field in ("chain", "message"):
            if not p.get(field):
                return {"ok": False,
                        "error": f"mint_sign_ref needs {field!r}"}
        if not p.get("address") and not p.get("public_key"):
            return {"ok": False,
                    "error": "mint_sign_ref needs address or public_key"}
        params = {"intent": "message_sign", "chain": p["chain"],
                  "message": p["message"],
                  "sign_type": p.get("sign_type", "personal"),
                  "purpose": p.get("purpose", "")}
        if p.get("address"):
            params["address"] = p["address"]
        if p.get("public_key"):
            params["public_key"] = p["public_key"]
        ref = self._mint_sign_ref(params)
        canon = json.dumps(params, sort_keys=True).encode()
        self.ledger.append(muse_id, canon, None, "sign-ref-minted")
        return {"ok": True, "human_approval_ref": ref,
                "expires_in": 300,
                "note": "single-use; present as human_approval_ref within 5 minutes"}

    # ----------------------- wallet-local metadata (direct, no queue)

    def _local_chia_rpc(self, p: dict):
        """Guards + wallet selection for local-metadata routes.

        Returns (rpc, None) or (None, error_dict). No seed is required —
        nothing is signed — but the chain must be a Chia network.
        """
        chain = p.get("chain")
        if chain not in chia.NETWORKS:
            return None, {"ok": False,
                          "error": f"Chia-only route, got chain {chain!r}"}
        try:
            rpc, _, _ = self._chia_sage_rpc(chain)
        except chia.SageError as e:
            return None, {"ok": False, "error": str(e)}
        return rpc, None

    def rt_offer_import(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(OFFER_IMPORT_FIELDS)
                or "chain" not in p or "offer" not in p
                or not isinstance(p["offer"], str)):
            return {"ok": False,
                    "error": "schema violation: offer_import needs chain, "
                             "offer (string)"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.import_offer(p["offer"])
            return {"ok": True, "imported": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_offer_delete(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(OFFER_DELETE_FIELDS)
                or "chain" not in p or not p.get("offer_id")):
            return {"ok": False,
                    "error": "schema violation: offer_delete needs chain, "
                             "offer_id"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.delete_offer(p["offer_id"])
            return {"ok": True, "deleted": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_offer_combine(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(OFFER_COMBINE_FIELDS)
                or "chain" not in p or "offers" not in p
                or not isinstance(p["offers"], list) or not p["offers"]):
            return {"ok": False,
                    "error": "schema violation: offer_combine needs chain, "
                             "offers[] (non-empty)"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            res = rpc.combine_offers(list(p["offers"]))
            return {"ok": True, "result": res}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_cat_update(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(CAT_UPDATE_FIELDS)
                or "chain" not in p or "record" not in p
                or not isinstance(p["record"], dict)):
            return {"ok": False,
                    "error": "schema violation: cat_update needs chain, "
                             "record (object)"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.update_cat(p["record"])
            return {"ok": True, "updated": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_did_update(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(DID_UPDATE_FIELDS)
                or "chain" not in p or "did_id" not in p):
            return {"ok": False,
                    "error": "schema violation: did_update needs chain, "
                             "did_id"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.update_did(p["did_id"], name=p.get("name"),
                           visible=bool(p.get("visible", True)))
            return {"ok": True, "updated": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_nft_update(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(NFT_UPDATE_FIELDS)
                or "chain" not in p or "nft_id" not in p):
            return {"ok": False,
                    "error": "schema violation: nft_update needs chain, "
                             "nft_id"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.update_nft(p["nft_id"],
                           visible=bool(p.get("visible", True)))
            return {"ok": True, "updated": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_nft_collection_update(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(NFT_COLLECTION_UPDATE_FIELDS)
                or "chain" not in p or "collection_id" not in p):
            return {"ok": False,
                    "error": "schema violation: nft_collection_update needs "
                             "chain, collection_id"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.update_nft_collection(
                p["collection_id"], visible=bool(p.get("visible", True)))
            return {"ok": True, "updated": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_nft_redownload(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(NFT_REDOWNLOAD_FIELDS)
                or "chain" not in p or "nft_id" not in p):
            return {"ok": False,
                    "error": "schema violation: nft_redownload needs chain, "
                             "nft_id"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.redownload_nft(p["nft_id"])
            return {"ok": True, "redownloaded": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    def rt_option_update(self, p: dict, muse_id: str) -> dict:
        if (not set(p).issubset(OPTION_UPDATE_FIELDS)
                or "chain" not in p or "option_id" not in p):
            return {"ok": False,
                    "error": "schema violation: option_update needs chain, "
                             "option_id"}
        rpc, err = self._local_chia_rpc(p)
        if err:
            return err
        try:
            rpc.update_option(p["option_id"],
                              visible=bool(p.get("visible", True)))
            return {"ok": True, "updated": True}
        except chia.SageError as e:
            return {"ok": False, "error": str(e)}

    # ------------------------------------------------------------ chia reads
    def rt_chia_read(self, p: dict, muse_id: str) -> dict:
        """Read-only (or wallet-local) Chia queries — never a spend.

        {"chain": "chia-testnet", "op": "<op>", ...op args}. The op
        allowlist below is the whole surface: anything else is rejected,
        so this route cannot become a generic RPC passthrough.
        """
        chain = p.get("chain")
        if chain not in chia.NETWORKS:
            return {"ok": False,
                    "error": f"chia_read is Chia-only, got {chain!r}"}
        op = p.get("op")
        if op not in _CHIA_READ_OPS:
            return {"ok": False,
                    "error": f"unknown chia_read op {op!r}"}
        # Native-path offers live in the local store, not in Sage: serve
        # our own records directly so reads work when Sage is down.
        if op == "get_offer" and p.get("offer_id"):
            rec = self._offer_load(p["offer_id"])
            if rec is not None:
                return {"ok": True, "result": rec}
        try:
            rpc, _, _ = self._chia_sage_rpc(chain)
            return {"ok": True, "result": _run_chia_read_op(self, rpc, op, p)}
        except chia.SageError as e:
            if op == "get_offers":
                local = self._offer_list_local()
                if local:
                    return {"ok": True, "result": local,
                            "note": "Sage unavailable; local native offers only"}
            return {"ok": False, "error": str(e)}

    def _decoded_queue(self):
        # Full decoded intent (to/value/chain/asset), never just a hash.
        out = []
        for qid, item in sorted(self.queue.items(), key=lambda kv: int(kv[0])):
            p = item["params"]
            entry = {
                "queue_id": qid,
                "chain": p.get("chain"),
                "destination": p.get("destination"),
                "asset": p.get("asset", "native"),
                "amount": p.get("amount_mojos",
                                p.get("amount_wei", p.get("amount_lamports"))),
                "purpose": p.get("purpose", ""),
                "muse_id": item.get("muse_id"),
                "queued_at": item.get("queued_at"),
                # The exact digest the mint gate authorizes for mint
                # intents (sha256 of the canonical params — the same bytes
                # the ledger's canon_digest covers). Shown alongside the
                # full decoded intent, never instead of it.
                "canon_digest": self._mint_intent_digest(p),
            }
            # Offer intents carry no single destination/asset/amount — the
            # human must see the decoded legs, never an opaque hash.
            intent = p.get("intent")
            if intent == "offer_make":
                entry.update({
                    "kind": "offer_make",
                    "offered": p.get("offered"),
                    "requested": p.get("requested"),
                    "fee_mojos": p.get("fee_mojos", 0),
                    "expires_at_second": p.get("expires_at_second"),
                    # S2: where the requested leg pays — always one of
                    # this wallet's own addresses, shown so the approver
                    # can see it.
                    "receive_address": p.get("receive_address"),
                    "receive_ph": p.get("_receive_ph"),
                    "destination": None, "asset": "offer", "amount": None,
                })
            elif intent == "forge_swap":
                forge = p.get("_forge") or {}
                entry.update({
                    "kind": "forge_swap",
                    # The approved bounds: give exactly this, take at least
                    # this. Execution re-quotes and refuses outside them.
                    "give": p.get("offered"),
                    "take_at_least": p.get("requested"),
                    "fee_mojos": p.get("fee_mojos", 0),
                    # What the daemon's own quote found, for the human.
                    "venue": "the Forge (Chia AMM)",
                    "router": forge.get("responder"),
                    "network": forge.get("network"),
                    "quoted_at": forge.get("quoted_at"),
                    "expected_out_mojos": forge.get("expected_out_mojos"),
                    "requester_min_out_mojos":
                        forge.get("requester_min_out_mojos"),
                    "price_impact_bps": forge.get("price_impact_bps"),
                    "total_fee_bps": forge.get("total_fee_bps"),
                    "route": forge.get("route"),
                    # Only give / take_at_least bind: the figures above are
                    # the router's, typed and bounded, for information.
                    "guarantee": "give exactly `give`; receive at least "
                                 "`take_at_least` or nothing settles",
                    "offer_ttl_seconds": self._forge_offer_ttl(),
                    "receive_address": p.get("receive_address"),
                    "receive_ph": p.get("_receive_ph"),
                    "destination": None, "asset": "forge_swap",
                    "amount": None,
                })
            elif intent == "offer_take":
                entry.update({
                    "kind": "offer_take",
                    "give": p.get("_give"),
                    "get": p.get("_get"),
                    "fee_mojos": p.get("fee_mojos", 0),
                    "destination": None, "asset": "offer", "amount": None,
                })
            elif intent == "dex_swap":
                # The human approves BOUNDS, not calldata: exact sell,
                # minimum buy, max slippage. The firm quote is fetched at
                # execution and must fit inside these bounds.
                entry.update({
                    "kind": "dex_swap",
                    "venue": p.get("venue"),
                    "sell_token": p.get("sell_token"),
                    "buy_token": p.get("buy_token"),
                    "sell_amount_wei": p.get("sell_amount_wei"),
                    "min_buy_amount_wei": p.get("min_buy_amount_wei"),
                    "max_slippage_bps": p.get("max_slippage_bps"),
                    "deadline_sec": p.get("deadline_sec"),
                    "destination": None, "asset": "dex_swap", "amount": None,
                    # S-20: what the venue's transaction is decoded against
                    # before anything is signed. The calldata itself only
                    # exists at execution; the decoded call is returned
                    # with the result.
                    "swap_checks": self._dex_swap_checks(p),
                })
            elif intent == "dex_lp_add":
                entry.update({
                    "kind": "dex_lp_add",
                    "protocol": p.get("protocol"),
                    "router": p.get("router"),
                    "position_manager": p.get("position_manager"),
                    "permit2": p.get("permit2"),
                    "token_a": p.get("token_a"),
                    "token_b": p.get("token_b"),
                    "amount_a_wei": p.get("amount_a_wei"),
                    "amount_b_wei": p.get("amount_b_wei"),
                    "amount_a_min_wei": p.get("amount_a_min_wei"),
                    "amount_b_min_wei": p.get("amount_b_min_wei"),
                    "liquidity": p.get("liquidity"),
                    "fee": p.get("fee"),
                    "tick_spacing": p.get("tick_spacing"),
                    "hooks": p.get("hooks"),
                    "tick_lower": p.get("tick_lower"),
                    "tick_upper": p.get("tick_upper"),
                    "deadline_sec": p.get("deadline_sec"),
                    "destination": None, "asset": "dex_lp_add", "amount": None,
                    # S-21: the pinned contracts, the position recipient
                    # and each leg under the policy key it is capped by.
                    "lp_checks": self._dex_lp_checks(p),
                })
            elif intent == "dex_lp_remove":
                entry.update({
                    "kind": "dex_lp_remove",
                    "protocol": p.get("protocol"),
                    "router": p.get("router"),
                    "position_manager": p.get("position_manager"),
                    "pair": p.get("pair"),
                    "token_a": p.get("token_a"),
                    "token_b": p.get("token_b"),
                    "token_id": p.get("token_id"),
                    "liquidity": p.get("liquidity"),
                    "amount_a_min_wei": p.get("amount_a_min_wei"),
                    "amount_b_min_wei": p.get("amount_b_min_wei"),
                    "burn_nft": p.get("burn_nft"),
                    "deadline_sec": p.get("deadline_sec"),
                    "destination": None, "asset": "dex_lp_remove",
                    "amount": None,
                })
            elif intent == "dex_lp_claim":
                entry.update({
                    "kind": "dex_lp_claim",
                    "protocol": p.get("protocol"),
                    "router": p.get("router"),
                    "position_manager": p.get("position_manager"),
                    "token_a": p.get("token_a"),
                    "token_b": p.get("token_b"),
                    "token_id": p.get("token_id"),
                    "deadline_sec": p.get("deadline_sec"),
                    "destination": None, "asset": "dex_lp_claim",
                    "amount": None,
                })
            elif intent == "contract_deploy":
                # The human approves a NEW CONTRACT: chain, purpose, the
                # decoded constructor args, and the value. Bytecode is
                # opaque — the daemon never claims to verify its semantics —
                # so the queue shows its length and sha256 for reference,
                # never just a hash in place of the decoded intent.
                code = bytes.fromhex(p["bytecode"][2:])
                entry.update({
                    "kind": "contract_deploy",
                    "new_contract": True,
                    "bytecode_len": len(code),
                    "bytecode_sha256": hashlib.sha256(code).hexdigest(),
                    "constructor_args": p.get("constructor_args"),
                    "value_wei": p.get("value_wei", 0),
                    "gas_limit": p.get("gas_limit"),
                    "destination": None, "asset": "contract_deploy",
                    "amount": p.get("value_wei", 0),
                })
            elif intent == "contract_call":
                # The human approves the DECODED call — contract, method,
                # args, value — never raw calldata. The daemon rebuilds
                # the calldata from these fields at execution.
                try:
                    calldata = abi_mod.encode_function_call(
                        p.get("method_abi"), p.get("args") or [])
                except abi_mod.AbiError as e:
                    calldata = None
                    entry["warning"] = (
                        f"this call no longer encodes ({e}); approving it "
                        "will fail")
                inputs = (p.get("method_abi") or {}).get("inputs") or []
                entry.update({
                    "kind": "contract_call",
                    "contract": p.get("contract"),
                    "method": p.get("method"),
                    # What the contract is really asked to run: the name
                    # above is a label, the selector is what binds.
                    "signature": "{}({})".format(
                        (p.get("method_abi") or {}).get("name"),
                        ",".join(str(i.get("type")) for i in inputs)),
                    "selector": calldata[:10] if calldata else None,
                    "calldata": calldata,
                    "args": p.get("args"),
                    "value_wei": p.get("value_wei", 0),
                    "gas_limit": p.get("gas_limit"),
                    "destination": p.get("contract"),
                    "asset": "contract_call",
                    "amount": p.get("value_wei", 0),
                })
            elif intent == "offer_cancel":
                entry.update({
                    "kind": "offer_cancel",
                    "offer_ids": p.get("offer_ids"),
                    "offered": p.get("_offered"),
                    "fee_mojos": p.get("fee_mojos", 0),
                    "destination": None, "asset": "offer", "amount": None,
                })
            elif intent in ("nft_mint", "nft_assign_did", "did_create",
                            "did_transfer", "did_normalize", "option_mint",
                            "option_transfer", "option_exercise",
                            "cat_issue", "clawback_finalize",
                            "coin_combine", "coin_split",
                            "coin_autocombine", "bulk_send", "multi_send",
                            "message_sign"):
                # Full Sage wallet surface. Only a field the intent really
                # has is shown as destination/asset/amount: a recipient
                # must never read as "none", and a missing asset must never
                # read as the native coin. Lists and ids are in `details`.
                detail = {
                    "kind": intent,
                    "fee_mojos": p.get("fee_mojos", 0),
                    "destination": p.get("destination"),
                    "asset": p.get("asset"),
                    "amount": p.get("amount_mojos"),
                }
                for key, value in p.items():
                    if value is not None and not key.startswith("_") \
                            and key not in ("intent", "chain", "purpose"):
                        detail.setdefault(key, value)
                if p.get("_strike") is not None:
                    # What exercising pays (to the option creator), per
                    # asset — the human approves the strike, not just ids.
                    detail["strike_legs"] = p["_strike"]
                entry.update(detail)
                if p.get("sign_type") == "typed_data":
                    card = self._typed_data_card(p.get("chain"),
                                                 p.get("message"))
                    entry["typed_data"] = card
                    entry["warning"] = card.get("warning") or card["refused"]
            if p.get("chain") in evm.CHAINS and intent != "message_sign":
                # The most this can cost on top of the amounts above.
                try:
                    entry["max_network_fee_wei"] = evm.fee_limits(
                        p["chain"], (self.evm_cfg.get("chains") or {}).get(
                            p["chain"]))[1]
                except evm.EvmError as e:
                    entry["warning"] = f"{e}; approving this will fail"
            blocked = self._over_caps(p)
            if blocked:
                entry["policy_block"] = blocked  # approving now is refused
            # Every stored field, whatever the intent: a field this method
            # does not know about still reaches the human.
            entry["details"] = _queue_details(p)
            out.append(entry)
        return out

    def rt_queue_read(self, p: dict, muse_id: str) -> dict:
        return {"ok": True, "queue": self._decoded_queue()}

    def rt_queue_approve(self, p: dict, muse_id: str) -> dict:
        qid = p.get("queue_id")
        if qid not in self.queue:
            return {"ok": False, "error": "unknown queue_id"}
        params = self.queue[qid]["params"]
        canon = json.dumps(params, sort_keys=True).encode()
        # Other payments may have used the cap since this one was queued.
        # Nothing was attempted, so the item stays for the human to decide.
        over = self._over_caps(params)
        if over:
            self.ledger.append(muse_id, canon, None, "approval-refused:" + over)
            return {"ok": False, "queue_id": qid, "still_queued": True,
                    "error": f"not approved: {over}. Nothing was sent and the "
                             "request is still queued. Approve it once the "
                             "24h window clears, or raise the cap in "
                             "policy.json and restart the daemon"}
        self.queue.pop(qid)
        self._save_queue()
        # Same pre-execution intent line as the auto-approve path: the queue
        # item is already popped (one approval = one execution attempt), so
        # the ledger is the crash record for the in-flight window.
        self.ledger.append(muse_id, canon, None, "executing")
        try:
            ex = self._execute_spend(params)
        except (evm.BroadcastUnknown, chia.BroadcastUnknown,
                chia_relay.BroadcastUnknown, solana_mod.BroadcastUnknown) as e:
            ref = (getattr(e, "tx_hash", None) or getattr(e, "signature", None)
                   or getattr(e, "reference", None))
            self._record_velocity_entries(params)
            self.ledger.append(muse_id, canon, ref,
                               "approved-submit-unknown:" + str(e))
            out = {"ok": True, "queue_id": qid, "tx_hash": ref,
                   "decision": "approved-submit-unknown",
                   "note": str(e)}
            if getattr(e, "watch", None):
                out["watch"] = e.watch  # forge_swap: what forge_status polls
            return out
        except (evm.EvmError, chia.SageError, chia_relay.RelayError,
                solana_mod.SolanaError, dex_mod.DexError) as e:
            # Approved but never executed: the human's approval is consumed,
            # the failure is ledgered, nothing is recorded as spent. The
            # agent reports it; the human re-requests if they still want it.
            self.ledger.append(muse_id, canon, None,
                               "approved-submit-failed:" + str(e))
            return {"ok": False, "queue_id": qid, "error": str(e)}
        self._record_velocity_entries(params)
        if ex["submitted"]:
            self.ledger.append(muse_id, canon, ex["tx_hash"], "approved-by-human")
            out = {"ok": True, "queue_id": qid,
                   "tx_hash": ex["tx_hash"],
                   "block": ex.get("block", ex.get("tx_height", ex.get("slot")))}
            # Contract executions carry their verified results — surface
            # them so the approver (and the agent) get the address/logs,
            # not just the hash.
            if ex.get("contract_address"):
                out["contract_address"] = ex["contract_address"]
            if ex.get("logs") is not None:
                out["logs"] = ex["logs"]
            _forge_result(out, ex)
            return out
        self.ledger.append(muse_id, canon, ex.get("offer_id"),
                           "approved-by-human")
        out = {"ok": True, "queue_id": qid, "note": ex.get("note", "")}
        if ex.get("offer_id"):
            out["offer_id"] = ex["offer_id"]
        if ex.get("offer"):
            out["offer"] = ex["offer"]
        if ex.get("signature"):
            out["signature"] = ex["signature"]
        if ex.get("signed_by"):
            out["signed_by"] = ex["signed_by"]
        return out

    def rt_queue_reject(self, p: dict, muse_id: str) -> dict:
        qid = p.get("queue_id")
        if qid not in self.queue:
            return {"ok": False, "error": "unknown queue_id"}
        item = self.queue.pop(qid)
        self._save_queue()
        self.ledger.append(muse_id, json.dumps(item["params"], sort_keys=True).encode(),
                           None, "rejected-by-human")
        return {"ok": True, "queue_id": qid}

    # Resolved outcomes for an "executing" ledger line. Anything else with
    # the same canon_digest leaves the execution unresolved — the human
    # must reconcile the chain before re-requesting.
    _RESOLVED_EXECUTIONS = frozenset({
        "approved", "approved-by-human",
        "approved-submit-failed", "approved-submit-unknown",
    })

    def unresolved_executions(self) -> list[dict]:
        """Ledger rows marked 'executing' with no later resolution row.

        This is the crash/ambiguity record: a daemon killed mid-execution
        (or a broadcast whose receipt never arrived and was never
        reconciled) leaves an 'executing' line with no outcome. Matching is
        by canon_digest, so it is a heuristic when two identical requests
        exist — err on the side of showing, not hiding.
        """
        rows = self.ledger.read_all()
        resolved: set[str] = set()
        executing: list[dict] = []
        for row in rows:
            digest = row.get("canon_digest")
            decision = (row.get("decision") or "")
            base = decision.split(":", 1)[0]
            if base == "executing":
                executing.append(row)
            elif base in self._RESOLVED_EXECUTIONS:
                resolved.add(digest)
        return [{"canon_digest": r["canon_digest"], "ts": r["ts"],
                 "requester_muse": r["requester_muse"]}
                for r in executing if r["canon_digest"] not in resolved]

    def rt_status(self, p: dict, muse_id: str) -> dict:
        out = {"ok": True, "queue_depth": len(self.queue),
               "spellbook_version": version_mod.local_version(self.config_dir),
               "seed_loaded": self.seed is not None,
               "std_seed_loaded": self.std_seed is not None,
               "key_derivation": self.key_derivation,
               "unresolved_executions": self.unresolved_executions()}
        # Public custody facts only (S-16): the backup state, where the
        # ceremony key lives, and the daemon's ceremony PUBLIC key the
        # hosted ceremony pages encrypt to (S-17).
        from spellbook import custody
        backup = self.backup_status()
        if backup["state"] == "pending":
            backup["action"] = custody.pending_message(self.config_dir)
        out["backup"] = backup
        out["custody"] = dict(getattr(self, "custody_info", None) or {})
        out["custody"]["ceremony_public_key"] = custody.public_key_info(
            self.config_dir)
        # Live balance lookups are OPT-IN (p["balances"]): each one is a
        # network round-trip that can run past the client's 10s timeout.
        # Plain `spellbook status` stays fast; the dashboard reads balances
        # through its own separate RPC path.
        if not p.get("balances"):
            out["balances"] = {}
            return out
        balances = {}
        signing_seed = (self.std_seed if self.key_derivation == "standard"
                        else self.seed)
        if signing_seed is not None:
            for chain, entry in (self.evm_cfg.get("chains") or {}).items():
                if not entry.get("enabled") or not entry.get("rpc_url"):
                    continue
                try:
                    addr = self._evm_key(chain)[1]
                    balances[chain] = {
                        "address": addr,
                        "balance_wei": evm.Rpc(entry["rpc_url"]).balance_wei(addr),
                    }
                except Exception as e:  # best effort — a down RPC is not a daemon failure
                    balances[chain] = {"error": str(e)}
        if (signing_seed is not None and self.cfg.get("chia_enabled", True)
                and self.chia_cfg.get("sage_data_home")):
            try:
                # The same guarded path every spend uses: pinned server
                # cert, pre-existing-listener probe, login by fingerprint
                # only (never an import). Select the daemon's own wallet
                # first: Sage reports the *selected* wallet, which may be a
                # foreign one left logged in by earlier tooling. Never
                # report another wallet's balance/address as the agent's
                # (O10).
                rpc, _, addr = self._chia_sage_rpc("chia-testnet")
                st = rpc.sync_status()
                balances["chia-testnet"] = {
                    "address": addr,
                    "balance_mojos": chia.amount_to_int(
                        st.get("selectable_balance", 0)),
                }
            except Exception as e:  # best effort — Sage down is not a daemon failure
                balances["chia-testnet"] = {"error": str(e)}
        if signing_seed is not None:
            # Solana: direct HTTPS JSON-RPC (no relay, no Sage). Devnet is
            # the default active network; mainnet-beta requires the
            # explicit flag (the gate is enforced at spend time — balances
            # simply read the configured active network).
            try:
                active = self._active_solana_chain()
            except Exception:
                active = None
            if active is not None:
                try:
                    info = solana_mod.NETWORKS[active]
                    kp = self._solana_keypair(active)
                    addr = solana_mod.address_of_keypair(kp)
                    rpc = solana_mod.SolanaRpc(
                        active, url=self.solana_cfg.get("rpc_url") or info["url"])
                    balances[active] = {
                        "address": addr,
                        "balance_lamports": rpc.get_balance_lamports(addr),
                    }
                except Exception as e:  # best effort — a down RPC is not a daemon failure
                    balances[active] = {"error": str(e)}
        out["balances"] = balances
        return out

    def rt_doctor(self, p: dict, muse_id: str) -> dict:
        """Read-only install health (SPEC §12b item 4).

        Presence/permissions/shape only — never key contents. The agent
        calls this instead of stat-ing the prefix itself (it cannot traverse
        /opt/spellbook). Failures map to repair actions via
        spellbook.doctor.repair_plan; only CODE problems are self-repairable,
        state problems (keys/tokens/config/ledger) fail closed.
        """
        checks = doctor_mod.run_checks(prefix=self.config_dir)
        report = doctor_mod.summary(checks)
        # The RPC envelope's "ok" means the report was produced; check
        # outcomes live in the report itself. (Previously a failed check
        # flipped the envelope "ok" to False with no "error" key, surfacing
        # client-side as a misleading "unknown daemon error".)
        return {"ok": True,
                "all_checks_passed": report["ok"],
                "passed": report["passed"],
                "failed": report["failed"],
                "skipped": report["skipped"],
                "checks": report["checks"]}

    def rt_addresses(self, p: dict, muse_id: str) -> dict:
        signing_seed = (self.std_seed if self.key_derivation == "standard"
                        else self.seed)
        if signing_seed is None:
            return {"ok": True, "addresses": {},
                    "note": "no seed configured — daemon serves policy/queue/ledger only"}
        if self.key_derivation == "standard":
            # One standard wallet: a single EVM account (same 0x address on
            # every EVM chain, as with MetaMask) and one BLS master key whose
            # testnet11/mainnet addresses differ only by bech32m HRP.
            from spellbook import chia_sign, stdkeys
            master_sk = stdkeys.chia_master_sk(self.std_seed)
            evm_addr = stdkeys.evm_address(stdkeys.evm_privkey(self.std_seed))
            per_label = {}
            for chain in kdf.CHAINS:
                if chain.startswith("chia-") and not self.cfg.get("chia_enabled", True):
                    continue
                if chain.startswith("evm-"):
                    per_label[chain] = evm_addr
                elif chain == "chia-testnet":
                    per_label[chain] = chia_sign.receive_address(
                        master_sk, 0, "testnet11")
                elif chain == "chia-mainnet":
                    per_label[chain] = chia_sign.receive_address(
                        master_sk, 0, "mainnet")
            # Solana standard path: SLIP-0010 m/44'/501'/0'/0' — the address
            # Phantom/Solflare show on mnemonic import. Solana addresses
            # are network-agnostic (base58 pubkey), so devnet and
            # mainnet-beta share one address in standard mode.
            sol_kp = solana_mod.standard_keypair(self.std_seed)
            sol_addr = solana_mod.address_of_keypair(sol_kp)
            per_label["solana-devnet"] = sol_addr
            per_label["solana-mainnet"] = sol_addr
            return {"ok": True, "addresses": {"default": per_label}}
        out = {}
        for label in self.cfg.get("labels", ["default"]):
            per_label = {}
            for chain in kdf.CHAINS:
                if chain.startswith("chia-") and not self.cfg.get("chia_enabled", True):
                    continue
                d = kdf.derive_labeled(self.seed, chain, label)
                per_label[chain] = d.get("address", d["pubkey_hex"])
            # Solana is not in kdf.CHAINS (derive_labeled reduces mod a
            # group order, which is invalid for ed25519) — derive
            # per-network keys via the Solana module instead. Devnet and
            # mainnet-beta keys differ by design (P9).
            for schain in ("solana-devnet", "solana-mainnet"):
                per_label[schain] = solana_mod.address_of_keypair(
                    solana_mod.custom_keypair(self.seed, schain, label))
            out[label] = per_label
        return {"ok": True, "addresses": out}

    def rt_ledger_read(self, p: dict, muse_id: str) -> dict:
        # P6: the ledger is read through the API, never the file.
        return {"ok": True, "rows": self.ledger.read_all()}

    def rt_sign_musebook_request(self, p: dict, muse_id: str) -> dict:
        # S1: Option B (fleet) adopted 2026-09-20 — each muse's own daemon may
        # sign for that muse when its config enables it; otherwise inert.
        if self._identity_key is None:
            return {"ok": False,
                    "error": "daemon-side Musebook signing is disabled pending the S1 decision"}
        for f in ("method", "path", "body"):
            if f not in p:
                return {"ok": False, "error": f"missing field {f}"}
        # The daemon builds the canonical string itself — it never signs
        # caller-supplied raw bytes (P1).
        canonical = spellsign.build_musebook_canonical(p["method"], p["path"], p["body"])
        signed = self._identity_key.sign(canonical)
        self.ledger.append(muse_id, canonical, None, "musebook-sign")
        return {"ok": True, "signature_hex": signed.signature.hex()}

    def rt_sign_dashboard_challenge(self, p: dict, muse_id: str) -> dict:
        """Sign the holdings dashboard's login challenge (review S-04).

        The agent never needs the raw identity seed: it fetches the
        challenge, has the daemon sign it under DASHBOARD_CHALLENGE_PREFIX
        and POSTs {challenge, signature, pubkey} to /api/auth/verify. The
        daemon builds the signed bytes itself from the one typed field and
        refuses anything not shaped like a dashboard challenge, so the
        route signs neither arbitrary bytes nor another domain's canonical
        string (P1). Same S1 gate as sign_musebook_request, rate-capped per
        minute, every signature ledgered.

        The dashboard binds nothing to the key: a login proves possession of
        some Ed25519 key and opens a read-only view of the addresses the
        agent names. So the route does not wait on S1. With identity
        signing on it signs with the muse's identity key (the pubkey those
        muses already log in with); otherwise with a login key the daemon
        generates once and keeps beside its config, derived from no seed.
        """
        if "challenge" not in p:
            return {"ok": False, "error": "missing field challenge"}
        try:
            canonical = spellsign.build_dashboard_challenge_canonical(p["challenge"])
        except ValueError as e:
            return {"ok": False, "error": str(e)}
        if not self._dashboard_sign_window.allow():
            self.ledger.append(muse_id, canonical, None,
                               "denied:dashboard-sign-rate")
            return {"ok": False,
                    "error": "dashboard signing rate cap reached; retry later"}
        key = self._dashboard_key()
        signed = key.sign(canonical)
        self.ledger.append(muse_id, canonical, None, "dashboard-challenge-sign")
        return {"ok": True,
                "signature_hex": signed.signature.hex(),
                "pubkey_hex": bytes(key.verify_key).hex(),
                "prefix": spellsign.DASHBOARD_CHALLENGE_PREFIX}

    DASHBOARD_KEY_FILE = "dashboard_ed25519.key"

    def _dashboard_key(self):
        """The key sign_dashboard_challenge signs with (see its docstring).

        The dedicated key is 32 random bytes, created once with O_EXCL and
        mode 0600 in the daemon's own directory, never derived from or
        related to any wallet seed, and never returned by any route.
        """
        if self._identity_key is not None:
            return self._identity_key
        from nacl.signing import SigningKey
        path = os.path.join(self.config_dir, self.DASHBOARD_KEY_FILE)
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            with open(path, "rb") as f:
                raw = f.read()
            if len(raw) != 32:
                raise ValueError(f"{path} is not a 32-byte key")
            return SigningKey(raw)
        raw = os.urandom(32)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        return SigningKey(raw)

    def rt_publish_directory_entry(self, p: dict, muse_id: str) -> dict:
        # Approve token only (checked in handle()). Distinct prefix (P1).
        if self._identity_key is None:
            return {"ok": False,
                    "error": "identity signing is disabled pending the S1 decision"}
        canonical = spellsign.build_directory_canonical(p.get("entry"))
        signed = self._identity_key.sign(canonical)
        self.ledger.append(muse_id, canonical, None, "directory-entry")
        # TODO(phase-1): publish per §8/O3.
        return {"ok": True, "signature_hex": signed.signature.hex(),
                "note": "TODO(phase-1): directory publication not yet implemented"}


def peer_uid(conn: socket.socket) -> int:
    # SO_PEERCRED: the kernel tells us who is on the other end of the socket.
    try:
        data = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", data)
        return uid
    except OSError:
        return -1


def serve(sock_path: str, daemon: Daemon):
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    # S2: the agent runs as its own OS user, not the daemon's. When the
    # config names a socket group, group members may connect (the token is
    # still the authentication; peer-UID allowlists are the authorization).
    group = daemon.cfg.get("socket_group")
    if group:
        import shutil
        shutil.chown(sock_path, group=group)
        os.chmod(sock_path, 0o770)
    else:
        os.chmod(sock_path, 0o700)
    srv.listen(16)
    print(f"spellbookd listening on {sock_path}", flush=True)
    while True:
        conn, _ = srv.accept()
        _serve_connection(conn, daemon)


def _serve_connection(conn, daemon) -> None:
    """Answer one client connection: one JSON line in, one JSON line out.

    A request can never terminate the process. Anything daemon.handle
    lets escape is logged as a traceback (frames and source only — no
    request body, no token) and answered with
    ``{"ok": false, "error": "internal error"}``.
    """
    try:
        uid = peer_uid(conn)
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            buf += chunk
        try:
            req = json.loads(buf.decode())
        except (ValueError, UnicodeDecodeError, RecursionError):
            conn.sendall(b'{"ok": false, "error": "bad json"}\n')
            return
        try:
            payload = json.dumps(daemon.handle(req, uid))
        except Exception:  # noqa: BLE001 — the daemon must outlive any request
            traceback.print_exc(file=sys.stderr)
            payload = json.dumps({"ok": False, "error": "internal error"})
        conn.sendall((payload + "\n").encode())
    except OSError:
        # The client went away mid-request (RST, EPIPE on send). Drop
        # the request; the daemon must not crash with it.
        pass
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(prog="spellbookd")
    ap.add_argument("--socket", required=True)
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    daemon = Daemon(args.config)
    serve(args.socket, daemon)


if __name__ == "__main__":
    main()
