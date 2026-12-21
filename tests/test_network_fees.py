"""Network fees are limited per chain and count toward the native cap."""
import json
import os

import pytest

from spellbook import evm
from spellbook.daemon import Daemon

EVM = "evm-46630"
GWEI = 10 ** 9
GAS = 100_000


class _Rpc(evm.Rpc):
    price = 8 * GWEI          # 10 gwei once the 25% headroom is added
    status = "0x1"
    send_error = None
    sent = 0

    def call(self, method, params=None):
        if method == "eth_sendRawTransaction":
            if self.send_error:
                raise self.send_error
            type(self).sent += 1
        return {"eth_chainId": hex(46630), "eth_getTransactionCount": "0x7",
                "eth_gasPrice": hex(self.price), "eth_estimateGas": hex(GAS),
                "eth_sendRawTransaction": "0x00",
                "eth_call": "0x" + "00" * 32,
                "eth_getTransactionReceipt": {
                    "status": self.status, "blockNumber": "0x5"}}[method]


FEE = GAS * 10 * GWEI


def _daemon(tmp_path, monkeypatch, cap=None, entry=None, **rpc):
    r = type("R", (_Rpc,), dict(rpc, sent=0))
    monkeypatch.setattr(evm, "Rpc", r)
    cfg = {"seed_path": str(tmp_path / "seed.key"),
           "allowed_request_uids": [os.getuid()],
           "allowed_approve_uids": [os.getuid()],
           "evm": {"chains": {EVM: dict({"enabled": True,
                                         "rpc_url": "http://x"},
                                        **(entry or {}))}}}
    policy = {"auto_approve_below": {f"{EVM}:native": 10 ** 18}}
    policy["daily_velocity_cap"] = {
        f"{EVM}:native": 10 ** 40 if cap is None else cap}
    for name, data in (("seed.key", "42" * 32),
                       ("spellbook.json", json.dumps(cfg)),
                       ("policy.json", json.dumps(policy)),
                       ("request.token", "aa" * 32),
                       ("approve.token", "bb" * 32), ("ledger.jsonl", "")):
        (tmp_path / name).write_text(data)
        (tmp_path / name).chmod(0o600)
    return Daemon(str(tmp_path)), r


PAY = {"chain": EVM, "destination": "0x" + "11" * 20, "amount_wei": 1,
       "purpose": "t"}


def _spent(d):
    return d.spent_last_24h(EVM, "native")


def test_a_wild_gas_price_is_never_sent(tmp_path, monkeypatch):
    d, rpc = _daemon(tmp_path, monkeypatch, price=1_000_000 * GWEI)
    r = d.rt_request_spend(PAY, "m")
    assert r["decision"] == "approved-submit-failed"
    assert "max_gas_price_wei" in r["error"]
    assert rpc.sent == 0 and _spent(d) == 0
    # A human's approval does not lift it.
    d.queue["1"] = {"params": PAY, "muse_id": "m", "queued_at": 0}
    assert d.rt_queue_approve({"queue_id": "1"}, "h")["ok"] is False
    assert rpc.sent == 0


def test_limits_come_from_config_and_bind_at_the_edge(tmp_path, monkeypatch):
    for limits, ok in (({"max_gas_price_wei": 10 * GWEI}, True),
                       ({"max_gas_price_wei": 10 * GWEI - 1}, False),
                       ({"max_network_fee_wei": FEE}, True),
                       ({"max_network_fee_wei": FEE - 1}, False),
                       ({"max_network_fee_wei": "1"}, False),
                       ({"max_gas_price_wei": 0}, False)):
        d, rpc = _daemon(tmp_path, monkeypatch, entry=limits)
        assert d.rt_request_spend(PAY, "m")["ok"] is ok, limits
        assert rpc.sent == int(ok)
        (tmp_path / "velocity.jsonl").unlink(missing_ok=True)


def test_every_listed_chain_has_a_limit():
    for chain in evm.CHAINS:
        price, fee = evm.fee_limits(chain)
        assert 0 < price <= 500 * GWEI and 0 < fee <= 10 ** 18 // 2


@pytest.mark.parametrize("rpc,counted", [
    ({}, 1 + FEE),
    ({"status": "0x0"}, FEE),  # reverted: the value stayed, the fee did not
    ({"send_error": evm.EvmError("timed out")}, 1 + FEE),
    ({"send_error": evm.RpcErrorReply("insufficient funds")}, 0),
])
def test_fees_count_unless_provably_not_paid(
        tmp_path, monkeypatch, rpc, counted):
    d, _ = _daemon(tmp_path, monkeypatch, **rpc)
    d.rt_request_spend(PAY, "m")
    assert _spent(d) == counted
    # and survive a restart
    assert _spent(Daemon(str(tmp_path))) == counted


def test_fees_cannot_drain_past_the_daily_cap(tmp_path, monkeypatch):
    d, rpc = _daemon(tmp_path, monkeypatch, cap=3 * FEE)
    out = [d.rt_request_spend(PAY, "m")["decision"] for _ in range(5)]
    assert rpc.sent == 2 and out[:2] == ["approved"] * 2
    assert _spent(d) <= 3 * FEE


def test_a_human_approval_does_not_lift_the_cap_for_fees(
        tmp_path, monkeypatch):
    d, rpc = _daemon(tmp_path, monkeypatch, cap=FEE)  # no room for the 1 wei
    d.queue["1"] = {"params": PAY, "muse_id": "m", "queued_at": 0}
    out = d.rt_queue_approve({"queue_id": "1"}, "h")
    assert out["ok"] is False and "daily native cap" in out["error"]
    assert rpc.sent == 0 and _spent(d) == 0


def test_fee_limit_covers_the_whole_intent(tmp_path, monkeypatch):
    """An approval plus the swap share one limit, not one each."""
    d, rpc = _daemon(tmp_path, monkeypatch,
                     entry={"max_network_fee_wei": 2 * FEE - 1})
    r = evm.Rpc("http://x")
    priv, sender = d._evm_key(EVM)

    def two(p):
        for n in (7, 8):
            d._evm_send_call(r, priv, 46630, sender, n, "0x" + "11" * 20, 0,
                             "0x01", 10 * GWEI, "call")
    d._dispatch_spend = two
    # The first landed, so the outcome is not a clean failure.
    with pytest.raises(Exception, match="per intent"):
        d._execute_spend({"chain": EVM, "intent": "message_sign"})
    assert rpc.sent == 1 and _spent(d) == FEE


def test_the_card_shows_the_fee_limit(tmp_path, monkeypatch):
    d, _ = _daemon(tmp_path, monkeypatch, entry={"max_network_fee_wei": 77})
    d.queue["1"] = {"params": PAY, "muse_id": "m", "queued_at": 0}
    assert d._decoded_queue()[0]["max_network_fee_wei"] == 77
