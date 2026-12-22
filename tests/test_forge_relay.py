"""forge_swap on the relay transport: the daemon builds and signs the
offer locally (chia_offer) from relay coin state — XCH -> CAT,
CAT -> XCH and CAT -> CAT — Sage is never consulted.

What is pinned here, because it is the custody boundary:

- execution with chia.forge_offer_transport="relay" makes the offer
  locally: exact give/ask legs, own receive puzzle hash, protocol
  expiry on the maker spends, valid BLS signatures;
- the full offer record is stored locally (transport "forge-relay"),
  its maker coins encumbered, and the pair blocked while it is open;
- forge_status proves completion from the relay alone (maker coins
  spent AND the CAT payout present at the payout puzzle hash) — spent
  maker coins without the payout stay "spent_unproven";
- a relay Forge offer cancels through the native cancel route;
- refusals before the offer exists are clean (insufficient relay
  funds, unsupported shapes) and settle exactly once afterwards.
"""
import hashlib
import json
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from test_daemon_native_offer import _fund_coin, _wallet_ph  # noqa: E402
from test_forge_swap import _Router, _swap, CAT, FEE, TXID  # noqa: E402

from spellbook import chia_offer, forge as forge_mod  # noqa: E402
from spellbook.chia_relay import RelayError  # noqa: E402
from spellbook.daemon import Daemon  # noqa: E402

CHAIN = "chia-testnet"
TEST_SEED_HEX = ("000102030405060708090a0b0c0d0e0f"
                 "101112131415161718191a1b1c1d1e1f")


def _write(path, data, mode=0o600):
    with open(path, "w") as f:
        f.write(data)
    os.chmod(path, mode)


class FakeRelayRpc:
    """Relay stand-in: serves coin state from dicts the test controls."""

    def __init__(self, url, token="", token_provider=None, timeout=60):
        self.url = url
        self.coins_list = []          # every coin the relay knows
        self.broadcasts = []

    def status(self, network=None):
        return {"ok": True, "network": "testnet11", "peak_height": 4715326,
                "peers": [], "peers_connected": 3}

    def coins(self, puzzle_hashes, network=None):
        want = set(puzzle_hashes)
        return [c for c in self.coins_list if c["puzzle_hash"] in want]

    def coin_ids(self, coin_id_hexes, network=None):
        by_id = {c["coin_id"]: c for c in self.coins_list}
        return {"coins": [by_id[i] for i in coin_id_hexes if i in by_id],
                "not_found": [i for i in coin_id_hexes if i not in by_id]}

    def broadcast(self, spend_bundle, network=None):
        self.broadcasts.append(spend_bundle)
        txid = hashlib.sha256(bytes.fromhex(spend_bundle)).hexdigest()
        return {"ok": True, "status": 1, "status_name": "SUCCESS",
                "error": None, "expected_txid": txid, "txid": txid}


@pytest.fixture()
def relay_forge(tmp_path, monkeypatch):
    cfgdir = str(tmp_path)
    _write(os.path.join(cfgdir, "seed.key"), TEST_SEED_HEX)
    _write(os.path.join(cfgdir, "request.token"), "11" * 32)
    _write(os.path.join(cfgdir, "approve.token"), "22" * 32)
    _write(os.path.join(cfgdir, "spellbook.json"), json.dumps({
        "allowed_request_uids": [os.getuid()],
        "allowed_approve_uids": [os.getuid()],
        "seed_path": os.path.join(cfgdir, "seed.key"),
        "labels": ["default"],
        "chia": {
            "network": "testnet11",
            "relay_urls": {"testnet11": "https://relay.example.com"},
            "relay_token": "t" * 32,
            "relay_scan_indices": 10,
            "forge_offer_transport": "relay",
        },
    }))
    _write(os.path.join(cfgdir, "policy.json"), json.dumps({}))
    _write(os.path.join(cfgdir, "ledger.jsonl"), "")
    fake = FakeRelayRpc("https://relay.example.com")
    import spellbook.chia_relay as relay_mod
    monkeypatch.setattr(relay_mod, "RelayRpc",
                        lambda url, token="", token_provider=None,
                        timeout=60: fake)
    router = _Router()
    monkeypatch.setattr(forge_mod, "_read", router.read)
    monkeypatch.setattr(forge_mod, "_send", router.send)
    d = Daemon(cfgdir)
    sage_calls = []
    from spellbook import chia as chia_mod

    def _no_sage(chain):
        sage_calls.append(chain)
        raise chia_mod.SageError("no usable sage_bin configured")
    monkeypatch.setattr(d, "_chia_sage_rpc", _no_sage)
    d.sage_calls = sage_calls
    return d, fake, router


def _fund(d, fake, amount=10_000_000_000):
    coin = _fund_coin(0, amount)
    fake.coins_list = [coin]
    return coin


def _queued_and_approved(d, router, **over):
    resp = d.rt_forge_swap(_swap(**over), "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is True, out
    return out


def _spend_maker_coins(fake, rec):
    by_id = {c["coin_id"]: c for c in fake.coins_list}
    for mc in rec["maker_coins"]:
        by_id[mc["coin_id"]]["spent_height"] = 200


def _pay_out(fake, rec, amount):
    fake.coins_list.append({
        "coin_id": hashlib.sha256(b"payout" + amount.to_bytes(8, "big")).hexdigest(),
        "parent_coin_info": "dd" * 32,
        "puzzle_hash": rec["cat_payout_ph"],
        "amount_mojos": amount,
        "created_height": 200,
        "spent_height": None,
    })


# ---------------------------------------------------------------- execution

def test_relay_forge_swap_builds_signs_and_settles_once(relay_forge):
    d, fake, router = relay_forge
    fund = _fund(d, fake)
    out = _queued_and_approved(d, router)
    assert out["tx_hash"] == TXID
    offer_id = out["offer_id"]
    assert len(offer_id) == 64
    assert d.sage_calls == [], "relay transport must never consult Sage"
    assert [s["dry_run"] for s in router.settles] == [True, False]

    rec = d._offer_load(offer_id)
    assert rec is not None and rec["transport"] == "forge-relay"
    assert rec["status"] == "open"
    assert rec["offered"] == [["native", 2_000_000]]
    assert rec["requested"] == [[CAT, 600]]  # the router's sized ask
    assert [mc["coin_id"] for mc in rec["maker_coins"]] == [fund["coin_id"]]
    assert rec["cat_payout_ph"] == chia_offer.cat_puzzle_hash(
        CAT, _wallet_ph(0)).hex()
    # The offer handed to the router is the stored one, with exact legs.
    assert router.settles[0]["offer"] == rec["offer"]
    parsed = chia_offer.parse_offer(rec["offer"])
    assert chia_offer.summarize_offer(parsed) == {
        "offered": [("native", 2_000_000)], "requested": [(CAT, 600)]}
    # Protocol expiry rides on the maker spends, inside the TTL window.
    now = int(time.time())
    assert now + 120 <= rec["expires_at_second"] <= now + 600
    for spend in parsed.spends:
        conds = chia_offer.parse_conditions(spend.solution)
        expiry = [chia_offer._atom_int(args[0])
                  for op, args in (chia_offer._condition_args(c) for c in conds)
                  if op == 85]
        assert expiry == [rec["expires_at_second"]]
    # Maker coins are encumbered everywhere; the pair is blocked.
    assert fund["coin_id"] in d._open_offer_coin_ids()
    assert offer_id in d._forge_open_offers()
    again = d.rt_forge_swap(_swap(), "muse")
    assert again["ok"] is False and offer_id in again["error"]


def test_relay_forge_swap_insufficient_relay_funds_is_a_clean_refusal(relay_forge):
    d, fake, router = relay_forge
    _fund(d, fake, amount=1_000_000)  # cannot cover amount_in + fee
    resp = d.rt_forge_swap(_swap(), "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is False and "insufficient XCH via relay" in out["error"]
    assert router.settles == [] and d._forge_open_offers() == {}
    assert d._offer_list_local() == []
    assert d.sage_calls == []


def test_relay_builder_refuses_unsupported_shapes(relay_forge):
    d, fake, router = relay_forge
    _fund(d, fake)
    with pytest.raises(RelayError):
        d._make_forge_offer_relay(CHAIN, "native", "native", 100, 100, 0,
                                  int(time.time()) + 600, {"_receive_ph": _wallet_ph(0).hex()})
    with pytest.raises(RelayError):
        d._make_forge_offer_relay(CHAIN, "nft:abc", "native", 100, 100, 0,
                                  int(time.time()) + 600, {"_receive_ph": _wallet_ph(0).hex()})


def test_relay_forge_ambiguous_settle_leaves_offer_open(relay_forge):
    d, fake, router = relay_forge
    _fund(d, fake)
    watch = {"launcher_ids": ["aa" * 32], "spent_coin_ids": ["ee" * 32]}
    router.settle_script = [None, (503, {"success": False, "ambiguous": True,
                                         "code": "FORGE_PUSH_PENDING",
                                         "transaction_id": TXID, "watch": watch})]
    resp = d.rt_forge_swap(_swap(), "muse")
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["decision"] == "approved-submit-unknown", out
    assert len(router.settles) == 2, "rehearsal + exactly one live settle"
    (offer_id,) = list(d._forge_open_offers())
    assert offer_id in out["note"]
    rec = d._offer_load(offer_id)
    assert rec is not None and rec["status"] == "open"


def test_config_validates_forge_offer_transport(tmp_path):
    from spellbook.config import load_config
    cfg = {"chia": {"forge_offer_transport": "relay"}}
    _write(os.path.join(str(tmp_path), "spellbook.json"), json.dumps(cfg))
    assert load_config(str(tmp_path))["chia"]["forge_offer_transport"] == "relay"
    cfg["chia"]["forge_offer_transport"] = "pigeon"
    _write(os.path.join(str(tmp_path), "spellbook.json"), json.dumps(cfg))
    with pytest.raises(ValueError):
        load_config(str(tmp_path))


# ------------------------------------------------------------------- status

def test_relay_forge_status_proves_completion_from_the_relay(relay_forge):
    d, fake, router = relay_forge
    _fund(d, fake)
    out = _queued_and_approved(d, router)
    offer_id = out["offer_id"]
    st = {"chain": CHAIN, "offer_id": offer_id, "watch": out["watch"]}
    rec = d._offer_load(offer_id)

    res = d.rt_forge_status(st, "m")
    assert res["ok"] is True and res["confirmed"] is False
    assert res["offer_status"] == "pending"

    # Maker coins spent but no CAT payout yet: not proven, stays open.
    _spend_maker_coins(fake, rec)
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is False and res["offer_status"] == "spent_unproven"
    assert offer_id in d._forge_open_offers()

    # The exact sized ask lands at the payout puzzle hash: proven.
    _pay_out(fake, rec, 600)
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is True and res["offer_status"] == "completed"
    assert d._forge_open_offers() == {}
    assert d._offer_load(offer_id)["status"] == "completed"
    # And it stays proven on a re-poll.
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is True and res["offer_status"] == "completed"
    assert d.sage_calls == []


def test_relay_forge_offer_cancels_through_the_native_route(relay_forge):
    d, fake, router = relay_forge
    _fund(d, fake)
    out = _queued_and_approved(d, router)
    offer_id = out["offer_id"]
    resp = d.rt_offer_cancel(
        {"chain": CHAIN, "offer_id": offer_id, "fee_mojos": 0}, "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    out2 = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out2["ok"] is True, out2
    assert len(fake.broadcasts) == 1
    assert out2["tx_hash"] == hashlib.sha256(
        bytes.fromhex(fake.broadcasts[0])).hexdigest()
    assert d._offer_load(offer_id)["status"] == "cancelled"
    res = d.rt_forge_status(
        {"chain": CHAIN, "offer_id": offer_id, "watch": out["watch"]}, "m")
    assert res["offer_status"] == "cancelled" and res["confirmed"] is False
    assert d._forge_open_offers() == {}
    assert d.sage_calls == []


# ---------------------------------------------------------------- CAT sell

def _fund_cat(fake, amount=1_500, seed=2):
    """A CAT coin at the wallet's CAT outer hash + its spent parent
    (a CAT settlement coin) in the fake relay state."""
    from spellbook import chia_sign
    outer = chia_offer.cat_puzzle_hash(CAT, _wallet_ph(0))
    lineage_parent = bytes([seed]) * 32
    parent_ph = chia_offer.cat_settlement_puzzle_hash(CAT)
    parent_id = chia_sign.coin_id(lineage_parent, parent_ph, 500)
    parent = {
        "coin_id": parent_id.hex(),
        "parent_coin_info": lineage_parent.hex(),
        "puzzle_hash": parent_ph.hex(),
        "amount_mojos": 500,
        "created_height": 100,
        "spent_height": 101,
    }
    coin = {
        "coin_id": chia_sign.coin_id(parent_id, outer, amount).hex(),
        "parent_coin_info": parent_id.hex(),
        "puzzle_hash": outer.hex(),
        "amount_mojos": amount,
        "created_height": 101,
        "spent_height": None,
    }
    fake.coins_list.extend([parent, coin])
    return coin


def _mock_lineage(monkeypatch):
    """Coinset puzzle-and-solution stand-in: the parent reveal is the
    canonical CAT settlement puzzle."""
    import spellbook.chia_relay as relay_mod
    reveal = chia_offer.cat_settlement_puzzle(CAT)
    from spellbook import chia_sign
    monkeypatch.setattr(
        relay_mod.CoinsetReads, "puzzle_and_solution",
        lambda self, coin_id, height: {
            "puzzle_reveal": chia_sign.ser(reveal).hex(),
            "solution": "80"})


def _sell_swap(router, **over):
    from test_forge_swap import _quote
    router.quotes = [_quote(net_in=1_400, amount_out=180_000_000,
                             give=CAT, take="0" * 64)]
    router.sized = 180_000_000
    p = _swap(asset_in=CAT, asset_out="native", amount_in_mojos=1_500,
              min_amount_out_mojos=170_000_000)
    p.update(over)
    return p


def test_relay_forge_cat_sell_builds_signs_and_settles_once(
        relay_forge, monkeypatch):
    d, fake, router = relay_forge
    _fund(d, fake)               # XCH for the fee
    cat_coin = _fund_cat(fake)   # 1,500 CAT to sell
    _mock_lineage(monkeypatch)
    resp = d.rt_forge_swap(_sell_swap(router), "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is True and out["tx_hash"] == TXID, out
    assert d.sage_calls == []
    assert [s["dry_run"] for s in router.settles] == [True, False]
    rec = d._offer_load(out["offer_id"])
    assert rec["offered"] == [[CAT, 1_500]]
    assert rec["requested"] == [["native", 180_000_000]]
    assert rec["payout_asset"] == "native"
    assert rec["payout_ph"] == _wallet_ph(0).hex()
    maker_ids = [mc["coin_id"] for mc in rec["maker_coins"]]
    assert cat_coin["coin_id"] in maker_ids
    assert cat_coin["coin_id"] in d._open_offer_coin_ids()
    parsed = chia_offer.parse_offer(rec["offer"])
    assert chia_offer.summarize_offer(parsed) == {
        "offered": [(CAT, 1_500)], "requested": [("native", 180_000_000)]}
    # Status: maker spent alone is not proof; the fresh native payout
    # coin at the receive hash proves completion (baseline excluded).
    st = {"chain": CHAIN, "offer_id": out["offer_id"], "watch": out["watch"]}
    _spend_maker_coins(fake, rec)
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is False
    assert res["offer_status"] == "spent_unproven"
    fake.coins_list.append({
        "coin_id": hashlib.sha256(b"native-payout").hexdigest(),
        "parent_coin_info": "dd" * 32,
        "puzzle_hash": rec["payout_ph"],
        "amount_mojos": 180_000_000,
        "created_height": 200,
        "spent_height": None,
    })
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is True and res["offer_status"] == "completed"


def test_relay_forge_cat_sell_insufficient_cat_is_clean_refusal(
        relay_forge, monkeypatch):
    d, fake, router = relay_forge
    _fund(d, fake)
    _fund_cat(fake, amount=100)  # cannot cover 1,500
    _mock_lineage(monkeypatch)
    resp = d.rt_forge_swap(_sell_swap(router), "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is False and "insufficient CAT" in out["error"]
    assert router.settles == [] and d._forge_open_offers() == {}
    assert d._offer_list_local() == []


def test_relay_forge_cat_sell_cancels_via_cat_coin(relay_forge, monkeypatch):
    d, fake, router = relay_forge
    _fund(d, fake)
    _fund_cat(fake)
    _mock_lineage(monkeypatch)
    resp = d.rt_forge_swap(_sell_swap(router), "muse")
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is True, out
    # Spend the native fee maker coin elsewhere so cancel must use the
    # CAT maker coin.
    rec = d._offer_load(out["offer_id"])
    by_id = {c["coin_id"]: c for c in fake.coins_list}
    for mc in rec["maker_coins"]:
        if mc["asset"] == "native":
            by_id[mc["coin_id"]]["spent_height"] = 200
    resp = d.rt_offer_cancel(
        {"chain": CHAIN, "offer_id": out["offer_id"], "fee_mojos": 0},
        "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    out2 = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out2["ok"] is True, out2
    assert len(fake.broadcasts) == 1
    assert d._offer_load(out["offer_id"])["status"] == "cancelled"
