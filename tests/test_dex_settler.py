"""A 0x swap may only reach a contract 0x's own registry vouches for."""
import pytest

import _dex_calldata as cd
from spellbook import dex, evm
from test_dex_pins import _fake_exec_daemon

OLD, NEW = "0x" + "71" * 20, "0x" + "72" * 20
REVERT = evm.RpcErrorReply("RPC error (eth_call): execution reverted")


def _word(addr):
    return "0x" + "00" * 12 + addr[2:]


class _Registry:
    """ownerOf(2) / prev(2) on 0x's deployer, one scripted answer each."""

    def __init__(self, current, previous=REVERT):
        self.answers = {"0x6352211e" + "0" * 63 + "2": current,
                        "0xe2603dc2" + "0" * 63 + "2": previous}
        self.asked = []

    def eth_call(self, to, data):
        assert to == "0x00000000000004533fe15556b1e086bb1a72ceae"
        self.asked.append(data)
        a = self.answers[data]
        if isinstance(a, Exception):
            raise a
        return a

    def nonce(self, _):
        return 5


def _swap(tmp_path, monkeypatch, rpc, venue="matcha", inner=cd.SETTLER):
    def quote(self, *a, **kw):
        return dex._norm_quote(
            venue=venue, chain_id=cd.CHAIN, sell_token=cd.SELL,
            buy_token=cd.BUY, sell_amount=cd.SELL_AMOUNT,
            buy_amount=3100 * 10 ** 6, min_buy_amount=None,
            price_impact_bps=None, gas_estimate=None,
            tx={"to": cd.HOLDER, "value": "0",
                "data": cd.ah_exec(operator=inner, target=inner)},
            allowance_target=cd.HOLDER, raw={})

    monkeypatch.setattr(dex.ZeroExClient, "quote", quote)
    monkeypatch.setattr(dex.CastClient, "quote", quote)
    d, rec = _fake_exec_daemon(tmp_path, monkeypatch, cd.CHAIN, rpc)
    return rec, lambda: d._execute_evm_swap({
        "venue": venue, "sell_token": cd.SELL, "buy_token": cd.BUY,
        "sell_amount_wei": cd.SELL_AMOUNT, "min_buy_amount_wei": cd.MIN_BUY,
        "max_slippage_bps": 50, "deadline_sec": None})


@pytest.mark.parametrize("venue", ["matcha", "cast"])
def test_the_current_settler_is_accepted(tmp_path, monkeypatch, venue):
    rpc = _Registry(_word(cd.SETTLER))
    rec, run = _swap(tmp_path, monkeypatch, rpc, venue)
    assert run()["submitted"] is True
    assert [c[0] for c in rec.calls] == ["approve", "send"]


def test_the_previous_settler_is_accepted(tmp_path, monkeypatch):
    rpc = _Registry(_word(NEW), _word(cd.SETTLER))
    rec, run = _swap(tmp_path, monkeypatch, rpc)
    assert run()["submitted"] is True


@pytest.mark.parametrize("venue", ["matcha", "cast"])
@pytest.mark.parametrize("current,previous,match", [
    (_word(NEW), _word(OLD), "not a 0x Settler"),
    (_word(NEW), REVERT, "not a 0x Settler"),        # a chain's first one
    (_word(NEW), evm.EvmError("unreachable"), "unreachable"),
    (REVERT, _word(cd.ATTACKER), "paused"),          # prev is no fallback
    (evm.EvmError("unreachable"), _word(cd.ATTACKER), "unreachable"),
    ("0x", "0x", "gave no address"),                 # no registry there
    (None, None, "gave no address"),
    ("0x" + "00" * 32, "0x" + "00" * 32, "gave no address"),
    ("0x" + "01" * 12 + cd.ATTACKER[2:], "0x", "gave no address"),
])
def test_anything_else_is_refused_before_any_approval(
        tmp_path, monkeypatch, venue, current, previous, match):
    rec, run = _swap(tmp_path, monkeypatch, _Registry(current, previous),
                     venue, inner=cd.ATTACKER)
    with pytest.raises(evm.EvmError, match=match):
        run()
    assert rec.calls == []


def test_selectors_match_their_signatures():
    for call, sig in ((dex.SETTLER_OWNER_OF_CALL, b"ownerOf(uint256)"),
                      (dex.SETTLER_PREV_CALL, b"prev(uint128)")):
        assert call[2:10] == evm.keccak256(sig)[:4].hex()
        assert int(call[10:], 16) == 2 and len(call) == 74
