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
from spellbook.chia_relay import RelayError, RelayRpc as _REAL_RELAY_RPC  # noqa: E402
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


def _pay_out(fake, rec, amount, height=200, spent=None):
    fake.coins_list.append({
        "coin_id": hashlib.sha256(
            b"payout" + amount.to_bytes(8, "big") + bytes([height % 256])).hexdigest(),
        "parent_coin_info": "dd" * 32,
        "puzzle_hash": rec["cat_payout_ph"],
        "amount_mojos": amount,
        "created_height": height,
        "spent_height": spent,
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


@pytest.mark.parametrize("amount,height", [
    (600, 150), (600, 201), (5000, 200), (599, 200)])
def test_another_payment_to_the_same_address_proves_nothing(
        relay_forge, amount, height):
    d, fake, router = relay_forge
    _fund(d, fake)
    out = _queued_and_approved(d, router)
    st = {"chain": CHAIN, "offer_id": out["offer_id"], "watch": out["watch"]}
    rec = d._offer_load(out["offer_id"])
    _pay_out(fake, rec, amount, height)
    _spend_maker_coins(fake, rec)      # in block 200, by something else
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is False and res["offer_status"] == "spent_unproven"


def test_a_payout_already_spent_on_still_proves_the_swap(relay_forge):
    d, fake, router = relay_forge
    _fund(d, fake)
    out = _queued_and_approved(d, router)
    rec = d._offer_load(out["offer_id"])
    _spend_maker_coins(fake, rec)
    _pay_out(fake, rec, 600, spent=205)
    res = d.rt_forge_status({"chain": CHAIN, "offer_id": out["offer_id"],
                             "watch": out["watch"]}, "m")
    assert res["confirmed"] is True and res["offer_status"] == "completed"


# ---------------------------------------------------- relay reads, coinset

class _Coinset:
    def __init__(self, fake):
        self.fake, self.calls = fake, 0

    def __call__(self, network):
        assert network == "testnet11"
        return self

    def coins(self, phs):
        self.calls += 1
        return FakeRelayRpc.coins(self.fake, phs)

    def coin_ids(self, ids):
        self.calls += 1
        return FakeRelayRpc.coin_ids(self.fake, ids)


def _fail(exc):
    def f(*a, **k):
        raise exc
    return f


@pytest.fixture()
def coinset(relay_forge, monkeypatch):
    from spellbook import chia_relay
    c = _Coinset(relay_forge[1])
    monkeypatch.setattr(chia_relay, "CoinsetReads", c)
    return c


@pytest.mark.parametrize("fallback", [False, True])
def test_a_relay_on_the_wrong_network_is_always_refused(
        relay_forge, coinset, fallback):
    d, fake, router = relay_forge
    _fund(d, fake)
    d.chia_cfg["coinset_fallback"] = fallback
    fake.status = lambda network=None: {"ok": True, "network": "mainnet",
                                        "peak_height": 1, "peers": []}
    with pytest.raises(RelayError, match="relay network"):
        d._native_relay_coins(CHAIN)
    assert coinset.calls == 0


def test_a_relay_that_is_down_is_an_error_unless_the_fallback_is_on(
        relay_forge, coinset):
    from spellbook.chia_relay import RelayRefusedDown
    d, fake, router = relay_forge
    coin = _fund(d, fake)
    fake.status = fake.coins = fake.coin_ids = _fail(
        RelayRefusedDown("no peers connected"))
    for read in (lambda: d._native_relay_coins(CHAIN),
                 lambda: d._read_coins(CHAIN, [coin["puzzle_hash"]]),
                 lambda: d._read_coin_ids(CHAIN, [coin["coin_id"]])):
        with pytest.raises(RelayError, match="no peers"):
            read()
    assert coinset.calls == 0
    d.chia_cfg["coinset_fallback"] = True
    assert d._native_relay_coins(CHAIN)[3] == [coin]
    assert d._read_coin_ids(CHAIN, [coin["coin_id"]])["coins"] == [coin]
    assert coinset.calls == 2


def test_a_refusal_never_goes_to_the_fallback(relay_forge, coinset):
    from spellbook.chia_relay import RelayRefused
    d, fake, router = relay_forge
    d.chia_cfg["coinset_fallback"] = True
    fake.coins = _fail(RelayRefused("HTTP 401"))
    with pytest.raises(RelayError, match="401"):
        d._read_coins(CHAIN, ["aa" * 32])
    assert coinset.calls == 0


@pytest.mark.parametrize("status,text,down,refused", [
    (503, "no peers connected", True, True), (502, "bad gateway", True, False),
    (401, "unauthorized", False, True), (429, "slow down", False, True)])
def test_relay_errors_say_whether_the_relay_is_down(
        monkeypatch, status, text, down, refused):
    from spellbook import chia_relay

    class Conn:
        def connect(self): pass
        def request(self, *a, **k): pass
        def close(self): pass
        def getresponse(self):
            r = type("R", (), {})()
            r.status, r.read = status, lambda: text.encode()
            return r
    rpc = _REAL_RELAY_RPC("https://relay.example.com", "t" * 32)
    monkeypatch.setattr(rpc, "_connection", Conn)
    with pytest.raises(RelayError) as e:
        rpc.status("testnet11")
    assert isinstance(e.value, chia_relay.RelayDown) is down
    assert isinstance(e.value, chia_relay.RelayRefused) is refused


def test_the_coinset_lookup_keeps_addresses_off_the_command_line(monkeypatch):
    import subprocess
    from spellbook import chia_relay
    seen = {}

    def run(cmd, **kw):
        seen.update(cmd=cmd, body=kw["input"])
        return type("R", (), {"stdout": b'{"success": true, "coin_records": []}'})
    monkeypatch.setattr(subprocess, "run", run)
    assert chia_relay.CoinsetReads("testnet11").coins(["ab" * 32]) == []
    assert "ab" * 32 not in " ".join(seen["cmd"])
    assert ("ab" * 32).encode() in seen["body"]


def test_config_validates_coinset_fallback(tmp_path):
    from spellbook.config import load_config
    for value, ok in ((True, True), (False, True), ("yes", False), (1, False)):
        _write(os.path.join(str(tmp_path), "spellbook.json"),
               json.dumps({"chia": {"coinset_fallback": value}}))
        if ok:
            load_config(str(tmp_path))
        else:
            with pytest.raises(ValueError, match="coinset_fallback"):
                load_config(str(tmp_path))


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
    d.chia_cfg["coinset_fallback"] = True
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
    # Status: maker spent alone is not proof; the exact native payout
    # created in that block proves completion.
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


def test_relay_forge_cat_sell_needs_the_coinset_setting(
        relay_forge, coinset):
    d, fake, router = relay_forge
    _fund(d, fake)
    _fund_cat(fake)
    resp = d.rt_forge_swap(_sell_swap(router), "muse")
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is False and "coinset_fallback" in out["error"]
    assert coinset.calls == 0
    assert router.settles == [] and d._offer_list_local() == []


@pytest.mark.parametrize("amount,height", [
    (180_000_000, 150), (180_000_000, 201),
    (9_000_000_000, 200)])                 # XCH change of a cancel
def test_other_xch_at_the_address_does_not_prove_a_cat_sale(
        relay_forge, monkeypatch, amount, height):
    d, fake, router = relay_forge
    _fund(d, fake)
    _fund_cat(fake)
    d.chia_cfg["coinset_fallback"] = True
    _mock_lineage(monkeypatch)
    out = _approve_sale(d, router)
    rec = d._offer_load(out["offer_id"])
    _spend_maker_coins(fake, rec)
    fake.coins_list.append({
        "coin_id": "5e" * 32, "parent_coin_info": "dd" * 32,
        "puzzle_hash": rec["payout_ph"], "amount_mojos": amount,
        "created_height": height, "spent_height": None})
    res = d.rt_forge_status({"chain": CHAIN, "offer_id": out["offer_id"],
                             "watch": out["watch"]}, "m")
    assert res["confirmed"] is False and res["offer_status"] == "spent_unproven"


def _approve_sale(d, router):
    resp = d.rt_forge_swap(_sell_swap(router), "muse")
    out = d.rt_queue_approve({"queue_id": resp["queue_id"]}, "human")
    assert out["ok"] is True, out
    return out


def test_an_offer_that_gives_a_cat_is_not_taken_natively(
        relay_forge, monkeypatch):
    d, fake, router = relay_forge
    _fund(d, fake)
    _fund_cat(fake)
    d.chia_cfg["coinset_fallback"] = True
    _mock_lineage(monkeypatch)
    rec = d._offer_load(_approve_sale(d, router)["offer_id"])
    with pytest.raises(chia_offer.OfferError, match="gives a non-native"):
        chia_offer.take_offer(d._chia_master_sk(CHAIN), "testnet11",
                              chia_offer.parse_offer(rec["offer"]), [], [],
                              _wallet_ph(0))


def test_relay_forge_cat_sell_insufficient_cat_is_clean_refusal(
        relay_forge, monkeypatch):
    d, fake, router = relay_forge
    _fund(d, fake)
    _fund_cat(fake, amount=100)  # cannot cover 1,500
    d.chia_cfg["coinset_fallback"] = True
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
    d.chia_cfg["coinset_fallback"] = True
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
