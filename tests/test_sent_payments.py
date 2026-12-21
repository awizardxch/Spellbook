"""A payment that may have left the machine is never recorded as failed.

Every error after the hand-off must be approved-submit-unknown and count
toward the caps; only an answer that proves nothing moved is a failure.
"""
import http.client
import json
import os
import urllib.error

import pytest

from spellbook import chia, chia_relay, evm, solana
from spellbook.daemon import Daemon

EVM = "evm-46630"
AMOUNT = 100


def _daemon(tmp_path):
    cfg = {"seed_path": str(tmp_path / "seed.key"),
           "allowed_request_uids": [os.getuid()],
           "allowed_approve_uids": [os.getuid()],
           "evm": {"chains": {EVM: {"enabled": True, "rpc_url": "http://x"}}}}
    policy = {"auto_approve_below": {f"{EVM}:native": 100},
              "daily_velocity_cap": {f"{EVM}:native": 250}}
    for name, data in (("seed.key", "42" * 32),
                       ("spellbook.json", json.dumps(cfg)),
                       ("policy.json", json.dumps(policy)),
                       ("request.token", "aa" * 32),
                       ("approve.token", "bb" * 32), ("ledger.jsonl", "")):
        (tmp_path / name).write_text(data)
        (tmp_path / name).chmod(0o600)
    return Daemon(str(tmp_path))


class _Rpc(evm.Rpc):
    """The real client over a scripted transport."""
    send = None        # exception, or JSON-RPC result
    receipts = None    # exception, or receipt
    sent = 0

    def __init__(self, url):
        super().__init__(url)

    def call(self, method, params=None):
        fixed = {"eth_chainId": hex(46630), "eth_getTransactionCount": "0x7",
                 # free gas: the caps below count the payments alone
                 "eth_gasPrice": "0x0", "eth_estimateGas": hex(30000)}
        if method in fixed:
            return fixed[method]
        if method == "eth_sendRawTransaction":
            type(self).sent += 1
        out = self.send if method == "eth_sendRawTransaction" else self.receipts
        if isinstance(out, Exception):
            raise out
        return out

    def wait_receipt(self, tx_hash, timeout=0.05, poll=0.01):
        return super().wait_receipt(tx_hash, timeout, poll)


def _spend(d):
    return d.rt_request_spend(
        {"chain": EVM, "destination": "0x" + "11" * 20,
         "amount_wei": AMOUNT, "purpose": "t"}, "m")


LOST = evm.EvmError("RPC unreachable: timed out")
OK = {"status": "0x1", "blockNumber": "0x5"}


@pytest.mark.parametrize("send,receipts", [
    (LOST, OK),
    (evm.RpcErrorReply("already known"), OK),
    (evm.RpcErrorReply("nonce too low"), OK),
    ("0x" + "ab" * 32, LOST),
    ("0x" + "ab" * 32, {"blockNumber": "0x5"}),      # no status
    ("0x" + "ab" * 32, "garbage"),
])
def test_evm_unclear_answers_hold_the_daily_cap(
        tmp_path, monkeypatch, send, receipts):
    rpc = type("R", (_Rpc,), {"send": send, "receipts": receipts, "sent": 0})
    monkeypatch.setattr(evm, "Rpc", rpc)
    d = _daemon(tmp_path)
    r = [_spend(d) for _ in range(6)]
    assert [x["decision"] for x in r[:2]] == ["approved-submit-unknown"] * 2
    assert r[0]["tx_hash"].startswith("0x") and len(r[0]["tx_hash"]) == 66
    assert rpc.sent == 2  # 2 x 100 fit a cap of 250; the third does not
    assert d.spent_last_24h(EVM, "native") == 200


@pytest.mark.parametrize("send,receipts", [
    (evm.RpcErrorReply("insufficient funds for gas * price + value"), None),
    (evm.RpcNotReached("connection refused"), None),
    ("0x" + "ab" * 32, {"status": "0x0", "blockNumber": "0x5"}),  # reverted
])
def test_evm_proof_that_nothing_moved_is_a_failure(
        tmp_path, monkeypatch, send, receipts):
    monkeypatch.setattr(evm, "Rpc", type(
        "R", (_Rpc,), {"send": send, "receipts": receipts}))
    d = _daemon(tmp_path)
    assert _spend(d)["decision"] == "approved-submit-failed"
    assert d.spent_last_24h(EVM, "native") == 0


def test_one_lost_receipt_read_does_not_lose_the_success(tmp_path, monkeypatch):
    answers = [LOST, None, OK]

    class R(_Rpc):
        send = "0x" + "ab" * 32

        def receipt(self, tx_hash):
            a = answers.pop(0)
            if isinstance(a, Exception):
                raise a
            return a
    monkeypatch.setattr(evm, "Rpc", R)
    assert _spend(_daemon(tmp_path))["decision"] == "approved"


def test_refused_connection_is_told_apart_from_a_timeout(monkeypatch):
    def refuse(*a, **k):
        raise urllib.error.URLError(ConnectionRefusedError())

    def hang(*a, **k):
        raise TimeoutError()
    for mod, rpc in ((evm, evm.Rpc("http://x")),
                     (solana, solana.SolanaRpc("solana-devnet"))):
        monkeypatch.setattr("urllib.request.urlopen", refuse)
        with pytest.raises(mod.RpcNotReached):
            rpc.call("m")
        monkeypatch.setattr("urllib.request.urlopen", hang)
        with pytest.raises(Exception) as e:
            rpc.call("m")
        assert not isinstance(e.value, mod.RpcNotReached)


# ---------------------------------------------------------------- solana

class _Sol:
    def __init__(self, send=None, status=None):
        self.send, self.status = send, status

    def send_transaction(self, raw):
        if self.send:
            raise self.send

    def wait_signature(self, sig):
        if isinstance(self.status, Exception):
            raise self.status
        return self.status


BUILT = {"signature": "sig", "raw_b64": "AA=="}


@pytest.mark.parametrize("rpc", [
    _Sol(solana.SolanaError("timed out")),
    _Sol(solana.RpcErrorReply("Transaction simulation failed: This "
                              "transaction has already been processed")),
    _Sol(None, KeyError("value")),
])
def test_solana_unclear_answers_are_unknown(rpc):
    with pytest.raises(solana.BroadcastUnknown) as e:
        solana.send_and_wait(rpc, BUILT)
    assert e.value.signature == "sig"


@pytest.mark.parametrize("rpc", [
    _Sol(solana.RpcErrorReply("Transaction simulation failed: custom error")),
    _Sol(solana.RpcNotReached("refused")),
    _Sol(None, solana.TxFailed("failed on-chain")),
])
def test_solana_proof_that_nothing_moved_is_a_failure(rpc):
    with pytest.raises(solana.SolanaError) as e:
        solana.send_and_wait(rpc, BUILT)
    assert not isinstance(e.value, solana.BroadcastUnknown)


# ---------------------------------------------------------------- transports

class _Conn:
    def __init__(self, status=200, body=b"{}", connect=None, read=None):
        self.status, self.body = status, body
        self._connect, self._read = connect, read

    def connect(self):
        if self._connect:
            raise self._connect

    def request(self, *a, **k):
        pass

    def getresponse(self):
        return self

    def read(self):
        if self._read:
            raise self._read
        return self.body

    def close(self):
        pass


@pytest.mark.parametrize("conn,refused", [
    (_Conn(connect=OSError("refused")), True),
    (_Conn(400, b"malformed spend bundle"), True),
    (_Conn(503, b'{"error": "no peers connected"}'), True),
    (_Conn(503, b"upstream down"), False),
    (_Conn(502, b"broadcast failed: TimeoutError"), False),
    (_Conn(read=TimeoutError()), False),
    (_Conn(body=b"<html>"), False),
])
def test_relay_client_marks_only_proven_refusals(conn, refused):
    r = chia_relay.RelayRpc("https://relay.example.com", "t" * 32)
    r._connection = lambda: conn
    with pytest.raises(chia_relay.RelayError) as e:
        r.broadcast("aa")
    assert isinstance(e.value, chia_relay.RelayRefused) is refused


@pytest.mark.parametrize("error,unknown", [
    (chia_relay.RelayError("relay transport failure: timed out"), True),
    (chia_relay.RelayRefused("HTTP 400"), False),
    # a peer may reject a bundle and still pass it on
    ({"status": 3, "status_name": "FAILED", "error": "x"}, True),
])
def test_relay_lost_answer_is_unknown(tmp_path, error, unknown):
    class R:
        def broadcast(self, *a):
            if isinstance(error, dict):
                return error
            raise error
    d = _daemon(tmp_path)
    d._dispatch_spend = lambda p: d._relay_broadcast_strict(R(), b"x", "testnet11")
    with pytest.raises(chia_relay.RelayError) as e:
        d._execute_spend({})
    assert isinstance(e.value, chia_relay.BroadcastUnknown) is unknown


def _sage(conn):
    rpc = object.__new__(chia.SageRpc)
    rpc._connection = lambda: conn
    return rpc


@pytest.mark.parametrize("conn,unknown", [
    (_Conn(connect=OSError("refused")), False),
    (_Conn(400, b"Invalid address"), False),
    (_Conn(500, b"Insufficient funds"), False),
    (_Conn(500, b"Database error"), True),
    (_Conn(read=http.client.RemoteDisconnected()), True),
    (_Conn(body=b"<html>"), True),
])
def test_sage_client_after_a_submitting_call(conn, unknown):
    with pytest.raises(chia.SageError) as e:
        _sage(conn).send_xch("xch1x", 1, 0)
    assert isinstance(e.value, chia.BroadcastUnknown) is unknown
    if conn._connect is None:  # a read-only call is never "sent"
        with pytest.raises(chia.SageError) as e:
            _sage(conn).sync_status()
        assert not isinstance(e.value, chia.BroadcastUnknown)


def test_any_error_after_the_hand_off_is_unknown(tmp_path):
    """Whatever breaks later, even a bug, cannot un-send the payment."""
    d = _daemon(tmp_path)

    def sage_no_inputs(p):
        return d._submit_sage_tx(None, {"summary": {}}, 0, "x")

    def bug(p):
        d._in_flight = "ref"
        raise KeyError("coin_id")
    for fn in (sage_no_inputs, bug):
        d._dispatch_spend = fn
        with pytest.raises(chia.BroadcastUnknown):
            d._execute_spend({})
        assert d._in_flight is None

    def before(p):
        raise chia.SageError("nothing sent")
    d._dispatch_spend = before
    with pytest.raises(chia.SageError) as e:
        d._execute_spend({})
    assert not isinstance(e.value, chia.BroadcastUnknown)


# ---------------------------------------------------------------- the card

INTENTS = ["offer_make", "offer_take", "offer_cancel", "forge_swap",
           "dex_swap", "dex_lp_add", "dex_lp_remove", "dex_lp_claim",
           "contract_deploy", "contract_call", "nft_mint", "nft_assign_did",
           "did_create", "did_transfer", "did_normalize", "option_mint",
           "option_transfer", "option_exercise", "cat_issue",
           "clawback_finalize", "coin_combine", "coin_split",
           "coin_autocombine", "bulk_send", "multi_send", "message_sign",
           "an_intent_added_later", None]


def _card(d, params):
    d.queue = {"1": {"params": params, "muse_id": "m", "queued_at": 0}}
    return d._decoded_queue()[0]


@pytest.mark.parametrize("intent", INTENTS)
def test_every_stored_field_reaches_the_human(tmp_path, monkeypatch, intent):
    d = _daemon(tmp_path)
    monkeypatch.setattr(d, "_dex_swap_checks", lambda p: {}, raising=False)
    monkeypatch.setattr(d, "_dex_lp_checks", lambda p: {}, raising=False)
    params = {"chain": EVM, "destination": "DEST", "asset": "ASSET",
              "clawback_at": 123, "memos": ["MEMO"], "bytecode": "0x6000",
              "a_field_added_later": "NEW"}
    if intent:
        params["intent"] = intent
    details = _card(d, params)["details"]
    for k, v in params.items():
        if k == "bytecode":
            assert details[k]["length"] == len(v)
        else:
            assert details[k] == v, k


def test_card_shows_recipient_asset_and_selector(tmp_path):
    d = _daemon(tmp_path)
    for intent in ("did_transfer", "option_transfer", "nft_assign_did"):
        c = _card(d, {"intent": intent, "chain": "chia-testnet",
                      "destination": "txch1evil", "clawback_at": 99})
        assert c["destination"] == "txch1evil" and c["clawback_at"] == 99
    bulk = {"intent": "bulk_send", "chain": "chia-testnet",
            "addresses": ["txch1a"], "amount_mojos": 5}
    xch = _card(d, dict(bulk, asset="native"))
    cat = _card(d, dict(bulk, asset="cc" * 32))
    assert (xch["asset"], cat["asset"]) == ("native", "cc" * 32)
    assert xch["amount"] == 5
    c = _card(d, {"intent": "contract_call", "chain": EVM, "contract": "0x1",
                  "method": "transfer", "args": ["0x" + "11" * 20, 5],
                  "method_abi": {"name": "transfer", "inputs": [
                      {"type": "address"}, {"type": "uint256"}]}})
    assert c["signature"] == "transfer(address,uint256)"
    assert c["selector"] == "0xa9059cbb"
    assert c["calldata"].startswith("0xa9059cbb")
