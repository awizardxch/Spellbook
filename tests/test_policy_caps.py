"""policy.json means what the human thinks it means: caps
hold at approval, a limit that could never apply is an error, and small
payments are neither unlimited nor exempt from the allowlist."""
import json
import os

import pytest

from spellbook.config import load_policy
from spellbook.daemon import Daemon
from spellbook.policy import Policy, evaluate

EVM, SOL, CHIA = "evm-46630", "solana-devnet", "chia-testnet"
NATIVE = f"{EVM}:native"
DEST = "0x" + "aB" * 20
CAT = "ab" * 32


def _write_policy(tmp_path, text):
    path = tmp_path / "policy.json"
    path.write_text(text if isinstance(text, str) else json.dumps(text))
    path.chmod(0o600)
    return str(tmp_path)


def _daemon(tmp_path, policy):
    _write_policy(tmp_path, policy)
    cfg = {"seed_path": str(tmp_path / "seed.key"),
           "allowed_request_uids": [os.getuid()],
           "allowed_approve_uids": [os.getuid()]}
    for name, data in (("seed.key", "42" * 32),
                       ("spellbook.json", json.dumps(cfg)),
                       ("request.token", "aa" * 32),
                       ("approve.token", "bb" * 32), ("ledger.jsonl", "")):
        (tmp_path / name).write_text(data)
        (tmp_path / name).chmod(0o600)
    d = Daemon(str(tmp_path))
    d.sent = []
    d._execute_spend = lambda p: d.sent.append(p) or {
        "submitted": True, "tx_hash": "0x1"}
    return d


def _pay(d, amount=200, **over):
    return d.rt_request_spend(dict({"chain": EVM, "destination": DEST,
                                    "amount_wei": amount}, **over), "m")


# -- caps at approval -------------------------------------------------------

def test_the_daily_cap_holds_at_approval(tmp_path):
    d = _daemon(tmp_path, {"daily_velocity_cap": {NATIVE: 250}})
    a, b = _pay(d)["queue_id"], _pay(d)["queue_id"]
    assert all("policy_block" not in c for c in d._decoded_queue())
    assert d.rt_queue_approve({"queue_id": a}, "h")["ok"] is True
    # The card says so before anyone clicks.
    assert "daily velocity cap" in d._decoded_queue()[0]["policy_block"]
    out = d.rt_queue_approve({"queue_id": b}, "h")
    assert out["ok"] is False and out["still_queued"] is True
    assert "raise the cap" in out["error"]
    assert len(d.sent) == 1 and d.spent_last_24h(EVM, "native") == 200
    assert "approval-refused" in d.ledger.read_all()[-1]["decision"]
    assert d.unresolved_executions() == []
    # It survives a restart, and goes through once the human raises the cap.
    _write_policy(tmp_path, {"daily_velocity_cap": {NATIVE: 400}})
    d2 = Daemon(str(tmp_path))
    d2._execute_spend = lambda p: {"submitted": True, "tx_hash": "0x2"}
    assert d2.rt_queue_approve({"queue_id": b}, "h")["ok"] is True
    assert d2.spent_last_24h(EVM, "native") == 400


def test_a_per_spend_cap_lowered_since_queueing_holds(tmp_path):
    d = _daemon(tmp_path, {})
    q = _pay(d)["queue_id"]
    d.policy = Policy(per_spend_cap={(EVM, "native"): 199})
    assert "per-spend" in d.rt_queue_approve({"queue_id": q}, "h")["error"]
    assert d.sent == [] and q in d.queue


@pytest.mark.parametrize("intent", ["contract_call", "contract_deploy"])
def test_contract_value_is_held_to_the_caps(tmp_path, intent):
    d = _daemon(tmp_path, {"daily_velocity_cap": {NATIVE: 250}})
    call = {"intent": intent, "chain": EVM, "value_wei": 251}
    r = d._run_fund_intent(call, "m", [], intent, force_queue=True)
    assert r["decision"] == "denied" and d.queue == {}
    r = d._run_fund_intent(dict(call, value_wei=250), "m", [],
                           intent, force_queue=True)
    assert r["decision"] == "queued"
    assert d.rt_queue_approve({"queue_id": r["queue_id"]}, "h")["ok"] is True
    assert d.spent_last_24h(EVM, "native") == 250


def test_an_unreadable_item_is_shown_and_never_approved(tmp_path):
    d = _daemon(tmp_path, {})
    d.queue["1"] = {"params": {"chain": EVM, "intent": "dex_swap"},
                    "muse_id": "m", "queued_at": 0}
    assert d._over_caps(d.queue["1"]["params"]).startswith("its amounts")
    assert d.rt_queue_approve({"queue_id": "1"}, "h")["ok"] is False
    assert d.sent == [] and d.rt_queue_reject({"queue_id": "1"}, "h")["ok"]


# -- one asset, one key -----------------------------------------------------

def test_solana_has_one_key_however_it_is_spelled(tmp_path):
    for key in ("SOL", "native"):
        d = _daemon(tmp_path, {"daily_velocity_cap": {f"{SOL}:{key}": 250}})
        d._active_solana_chain = lambda: SOL
        (tmp_path / "velocity.jsonl").unlink(missing_ok=True)
        got = []
        for asset in ("SOL", "native"):
            r = d.rt_request_spend({"chain": SOL, "destination": "x",
                                    "asset": asset, "amount_lamports": 200},
                                   "m")
            got.append(r["decision"])
            if r["decision"] == "queued":
                assert d.rt_queue_approve({"queue_id": r["queue_id"]},
                                          "h")["ok"] is True
        assert got == ["queued", "denied"], key
        (tmp_path / "velocity.jsonl").unlink()


def test_hex_case_is_not_a_way_around_a_cap(tmp_path):
    d = _daemon(tmp_path, {"per_spend_cap": {f"{CHIA}:{CAT}": 5}})
    for cat in (CAT, CAT.upper()):
        r = d.rt_request_spend({"chain": CHIA, "destination": "txch1x",
                                "asset": cat, "amount_mojos": 6}, "m")
        assert r["decision"] == "denied", cat
    assert d._over_caps({"chain": CHIA, "intent": "offer_make", "offered": [
        {"asset": CAT, "amount_mojos": 3},
        {"asset": CAT.upper(), "amount_mojos": 3}]})


# -- auto-approve -----------------------------------------------------------

def test_auto_approve_needs_a_daily_cap(tmp_path, capsys):
    d = _daemon(tmp_path, {"auto_approve_below": {NATIVE: 100}})
    assert NATIVE in capsys.readouterr().err
    r = _pay(d, 100)
    assert r["decision"] == "queued" and "daily_velocity_cap" in r["reason"]
    d = _daemon(tmp_path, {"auto_approve_below": {NATIVE: 100},
                           "daily_velocity_cap": {NATIVE: 250}})
    assert "auto_approve_below for" not in capsys.readouterr().err
    assert [_pay(d, 100)["decision"] for _ in range(4)] == [
        "approved", "approved", "denied", "denied"]


def test_the_allowlist_covers_small_payments():
    p = Policy(auto_approve_below={(EVM, "native"): 100},
               daily_velocity_cap={(EVM, "native"): 1000},
               destination_allowlist={(EVM, "native"): {DEST}})
    assert evaluate(p, EVM, "native", 1, "0x" + "22" * 20, 0).verdict == "denied"
    assert evaluate(p, EVM, "native", 1, DEST, 0).verdict == "approved"
    # checksum case is not part of an EVM address
    assert evaluate(p, EVM, "native", 1, DEST.lower(), 0).verdict == "approved"


# -- policy.json ------------------------------------------------------------

@pytest.mark.parametrize("bad,match", [
    ({"daily_velocty_cap": {NATIVE: 5}}, "daily_velocty_cap"),
    ({"per_spend_cap": {"evm-46360:native": 5}}, "evm-46360"),
    ({"per_spend_cap": {EVM: 5}}, "chain"),
    ({"per_spend_cap": {f"{EVM}:ETH": 5}}, "asset"),
    ({"per_spend_cap": {f"{EVM}:0x1234": 5}}, "asset"),
    ({"per_spend_cap": {f"{EVM}:0x{'ee' * 20}": 5}}, "asset"),
    ({"per_spend_cap": {f"{SOL}:USDC": 5}}, "SOL"),
    ({"per_spend_cap": {f"{CHIA}:XCH": 5}}, "asset"),
    ({"per_spend_cap": {f"{SOL}:SOL": 5, f"{SOL}:native": 6}}, "twice"),
    ({"per_spend_cap": {NATIVE: "5"}}, "whole number"),
    ({"per_spend_cap": {NATIVE: -1}}, "whole number"),
    ({"per_spend_cap": {NATIVE: 0.5}}, "whole number"),
    ({"per_spend_cap": {NATIVE: True}}, "whole number"),
    ({"per_spend_cap": {NATIVE: None}}, "whole number"),
    ({"per_spend_cap": 5}, "must be an object"),
    ({"destination_allowlist": {NATIVE: DEST}}, "list of addresses"),
    ([], "must be an object"),
    ('{"per_spend_cap": {"%s": 5, "%s": 9}}' % (NATIVE, NATIVE), "twice"),
    ('{"per_spend_cap": {"%s": 5}, "per_spend_cap": {}}' % NATIVE, "twice"),
])
def test_a_limit_that_would_not_apply_is_an_error(tmp_path, bad, match):
    with pytest.raises(ValueError, match=match):
        load_policy(_write_policy(tmp_path, bad))


def test_valid_policies_load(tmp_path):
    assert load_policy(_write_policy(tmp_path, {})) == Policy()
    token = "0x" + "Ab" * 20
    p = load_policy(_write_policy(tmp_path, {
        "per_spend_cap": {NATIVE: 1e18, f"{EVM}:{token}": 0,
                          f"{CHIA}:{CAT.upper()}": 7, f"{SOL}:native": 8,
                          f"{CHIA}:nft:nft1abc": 0},
        "destination_allowlist": {NATIVE: [DEST]}}))
    assert p.per_spend_cap == {
        (EVM, "native"): 10 ** 18, (EVM, token.lower()): 0, (CHIA, CAT): 7,
        (SOL, "SOL"): 8, (CHIA, "nft:nft1abc"): 0}
    assert p.destination_allowlist == {(EVM, "native"): {DEST}}
