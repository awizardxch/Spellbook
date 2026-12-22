"""forge_swap: a swap on the Forge (Chia AMM) through the agent wallet.

What is pinned here, because it is the custody boundary:

- the requester names bounds only (no route, quote, router URL or payee);
- the router comes from the daemon's config and must serve the right network;
- a forge_swap always queues for the human, even under auto-approve;
- execution quotes again, refuses below the approved minimum or on a changed
  router, has Sage make the offer (own payee, short expiry), rehearses, then
  settles ONCE: an ambiguous settle is reported with its watch, never resent;
- the read client retries only reads.

No network and no live wallet: the router is a recording fake behind
spellbook.forge's two transport functions, and Sage is the offer-capable fake
from test_offers.
"""
import sys
import time

import pytest

sys.path.insert(0, "tests")

from test_offers import _OfferFake, _offer_daemon  # noqa: E402

from spellbook import chia  # noqa: E402
from spellbook import forge as forge_mod  # noqa: E402
from spellbook.policy import Policy  # noqa: E402

CAT = "cd" * 32
NATIVE = "0" * 64
POOL = "aa" * 32
TESTNET_ROUTER = forge_mod.DEFAULT_RESPONDERS["testnet11"]
FEE = 6_000_000_000
TXID = "ab" * 32


SINGLE_BODY = {"launcher_id": POOL, "in_index": 0, "out_index": 1}


def _quote(net_in=1_940_000, amount_out=600, executable=True, give=NATIVE,
           take=CAT, body=None, venue="forge-swap"):
    """A quote as the router answers it (testnet11, 2026-10-17): `intent.offer` is the
    NET entry -- the amount less the router's fee, which `build` pays beside it -- and
    the single-pool body carries in/out indexes and a fee_destination."""
    return {"executable": executable,
            "settlement": {"venue": venue,
                           "body": body or dict(SINGLE_BODY, fee_destination="ee" * 32)},
            "intent": {"kind": "forge-swap",
                       "offer": [{"asset_id": give, "amount": str(net_in)}],
                       "request": [{"asset_id": take, "amount": str(amount_out)}],
                       "price_impact_bps": 14, "total_fee_bps": 330,
                       "route": [{"pool": POOL, "in": give, "out": take}],
                       "branches": []}}


class _Router:
    """The Forge router: answers reads by path, settles from a script."""

    def __init__(self, network="testnet11"):
        self.network = network
        self.quotes = [_quote()]
        self.settles = []          # bodies POSTed to /swap, in order
        self.settle_script = []    # (status, payload) or an exception, per call
        self.reads = []
        self.sized = 600           # what /size says a wallet-built offer asks for
        self.sizes = []            # bodies POSTed to /size
        self.holding = []          # wallet keys holding a listed NFT
        self.proofs = []           # fee proofs registered, in order
        self.proof_error = None    # what a registration is refused with
        self.size_answer = None    # a fixed (malformed) /size answer, or a ForgeError
        self.status_answer = {"success": True, "confirmed": True,
                              "proof": "pre-trade tips spent", "pools": []}

    def read(self, method, url, body=None, timeout=30, sleep=None):
        self.reads.append((method, url, body))
        if url.endswith("/api/v1/agent/markets"):
            return {"success": True, "network": self.network, "markets": []}
        if url.endswith("/api/v1/agent/quote"):
            return {"success": True, "quotes": list(self.quotes)}
        if url.endswith("/api/fee-rate"):
            if body["action"] == "holdings":
                return {"success": True, "keys": (
                    self.holding(body["keys"]) if callable(self.holding)
                    else list(self.holding))}
            assert body["action"] == "register"
            if self.proof_error:
                raise forge_mod.ForgeError(self.proof_error)
            self.proofs.append(body["proof"])
            return {"success": True, "ok": True}
        if url.endswith("/api/v1/agent/size"):
            self.sizes.append(body)
            if self.holding and not self.proofs and not body.get("accept_unproven_rate"):
                raise forge_mod.ForgeError("these addresses claim the NFT rate; prove it")
            if isinstance(self.size_answer, BaseException):
                raise self.size_answer
            if self.size_answer is not None:
                return self.size_answer
            return {"success": True,
                    "offer": [{"asset_id": body["asset_in"], "amount": body["amount_in"]}],
                    "request": [{"asset_id": body["asset_out"], "amount": str(self.sized)}]}
        if url.endswith("/api/v1/agent/status"):
            return dict(self.status_answer)
        raise AssertionError(f"unexpected read {url}")

    def send(self, method, url, body, timeout):
        assert url.endswith("/api/v1/agent/swap"), url
        self.settles.append(dict(body))
        step = self.settle_script.pop(0) if self.settle_script else None
        if isinstance(step, BaseException):
            raise step
        if step is not None:
            return step
        if body.get("dry_run"):
            return 200, {"success": True, "dry_run": True,
                         "result": {"transaction_id": TXID, "cost": 900_000_000}}
        return 202, {"success": True, "pending": True, "transaction_id": TXID,
                     "watch": {"launcher_ids": [POOL], "spent_coin_ids": ["ee" * 32]}}


class _ExpiringFake(_OfferFake):
    def make_offer(self, offered, requested, fee_mojos=0, receive_address=None,
                   expires_at_second=None):
        self.last_make = {"receive_address": receive_address,
                          "expires_at_second": expires_at_second}
        return super().make_offer(offered, requested, fee_mojos,
                                  receive_address, expires_at_second)


@pytest.fixture
def forge_daemon(tmp_path, monkeypatch):
    d, _ = _offer_daemon(tmp_path, monkeypatch)
    fake = _ExpiringFake("x")
    monkeypatch.setattr(chia, "SageRpc", lambda *a, **k: fake)
    router = _Router()
    monkeypatch.setattr(forge_mod, "_read", router.read)
    monkeypatch.setattr(forge_mod, "_send", router.send)
    return d, fake, router


def _swap(**over):
    p = {"intent": "forge_swap", "chain": "chia-testnet", "asset_in": "native",
         "asset_out": CAT, "amount_in_mojos": 2_000_000,
         "min_amount_out_mojos": 550, "fee_mojos": FEE, "purpose": "test"}
    p.update(over)
    return p


def _queued(d, router, **over):
    resp = d.rt_forge_swap(_swap(**over), "muse")
    assert resp["ok"] is True and resp["decision"] == "queued", resp
    assert router.settles == [], "nothing settles before approval"
    return resp["queue_id"]


# ------------------------------------------------------------- the client

def test_router_comes_from_config_https_only():
    assert forge_mod.responder_for("testnet11", {}) == TESTNET_ROUTER
    assert forge_mod.responder_for("mainnet", None) == forge_mod.DEFAULT_RESPONDERS["mainnet"]
    cfg = {"forge_responders": {"testnet11": "https://router.example/"}}
    assert forge_mod.responder_for("testnet11", cfg) == "https://router.example"
    assert forge_mod.responder_for(
        "testnet11", {"forge_responders": {"testnet11": "http://127.0.0.1:8787"}}
    ) == "http://127.0.0.1:8787"
    for bad in ("http://router.example", "https://router.example/api",
                "https://router.example/?x=1", "ftp://router.example"):
        with pytest.raises(forge_mod.ForgeError):
            forge_mod.responder_for("testnet11", {"forge_responders": {"testnet11": bad}})
    with pytest.raises(forge_mod.ForgeError):
        forge_mod.responder_for("simnet", {})


def test_candidates_are_executable_wallet_routes_best_first():
    split_body = {"branches": [{"launcher_ids": [POOL], "path": [NATIVE, CAT], "amount_in": "1"}]}
    answer = {"quotes": [
        _quote(executable=False, amount_out=999),
        _quote(net_in=2_000_001, amount_out=998),                # gives more than amount_in
        _quote(amount_out=996, take=NATIVE),                     # wrong asset out
        _quote(amount_out=995, venue="forge-multihop",
               body={"launcher_ids": [POOL, POOL], "path": [NATIVE, CAT, CAT]}),
        _quote(amount_out=994, venue="forge-vault-route", body={"vault_route": {}}),
        _quote(amount_out=600),
        # The router's own "offer" is dropped with every other non-lane key;
        # the daemon adds its wallet's offer.
        _quote(amount_out=700, body=dict(SINGLE_BODY, offer="x")),
        _quote(amount_out=650, venue="forge-split", body=split_body),
    ]}
    found = forge_mod.candidates(answer, NATIVE, CAT, 2_000_000)
    assert [c["quoted_out"] for c in found] == [700, 650, 600]
    assert found[0]["settlement_body"] == SINGLE_BODY
    assert found[1] == {"venue": "forge-split", "settlement_body": split_body,
                        "quoted_out": 650, "intent": found[1]["intent"]}
    assert forge_mod.candidates({"quotes": []}, NATIVE, CAT, 1) == []


def test_size_sets_the_ask_and_never_the_give():
    c = forge_mod.candidates({"quotes": [_quote()]}, NATIVE, CAT, 2_000_000)[0]
    sent = []

    def read(method, url, body=None):
        sent.append(body)
        return {"success": True, "offer": [{"asset_id": NATIVE, "amount": "2000000"}],
                "request": [{"asset_id": CAT, "amount": "640"}]}
    assert forge_mod.size("https://r", NATIVE, CAT, 2_000_000, c, read=read) == 640
    assert sent[0] == {"asset_in": NATIVE, "asset_out": CAT, "amount_in": "2000000",
                       "settlement": {"venue": "forge-swap", "body": SINGLE_BODY},
                       "addresses": []}
    for bad in ({"offer": [{"asset_id": NATIVE, "amount": "2000001"}],
                 "request": [{"asset_id": CAT, "amount": "640"}]},
                {"offer": [{"asset_id": NATIVE, "amount": "2000000"}],
                 "request": [{"asset_id": NATIVE, "amount": "640"}]},
                {"offer": [{"asset_id": NATIVE, "amount": "2000000"}], "request": []},
                {"offer": "x"}):
        with pytest.raises(forge_mod.ForgeError):
            forge_mod.size("https://r", NATIVE, CAT, 2_000_000, c, read=lambda *a, **k: bad)


def test_pick_sized_falls_through_to_the_next_route():
    answer = {"quotes": [_quote(amount_out=700), _quote(amount_out=650,
                                                        body=dict(SINGLE_BODY, launcher_id="bb" * 32))]}

    def read(method, url, body=None):
        if body["settlement"]["body"]["launcher_id"] == POOL:
            raise forge_mod.ForgeError("multi-hop cannot be sized")
        return {"offer": [{"asset_id": NATIVE, "amount": "2000000"}],
                "request": [{"asset_id": CAT, "amount": "630"}]}
    pick = forge_mod.pick_sized("https://r", answer, NATIVE, CAT, 2_000_000, read=read)
    assert pick["amount_out"] == 630 and pick["settlement_body"]["launcher_id"] == "bb" * 32
    assert forge_mod.pick_sized("https://r", {"quotes": []}, NATIVE, CAT, 1, read=read) is None


def test_settle_is_sent_once_and_classified_by_its_answer():
    def run(answer, dry=False):
        calls = []

        def send(method, url, body, timeout):
            calls.append(body)
            if isinstance(answer, BaseException):
                raise answer
            return answer
        try:
            out = forge_mod.settle("https://r", {"launcher_id": POOL, "offer": "o"},
                                   dry_run=dry, send=send)
        except forge_mod.ForgeError as e:
            out = e
        assert len(calls) == 1, "a settle is never retried"
        assert calls[0]["dry_run"] is dry, "dry_run is always set by the daemon"
        return out

    assert run((202, {"success": True, "transaction_id": TXID}))["transaction_id"] == TXID
    refused = run((409, {"success": False, "error": "pool pays 5, trader asks 6"}))
    assert type(refused) is forge_mod.ForgeError
    pending = run((503, {"success": False, "ambiguous": True, "code": "FORGE_PUSH_PENDING",
                         "transaction_id": TXID, "watch": {"launcher_ids": [POOL]}}))
    assert isinstance(pending, forge_mod.ForgeAmbiguous)
    assert pending.transaction_id == TXID and pending.watch == {"launcher_ids": [POOL]}
    assert isinstance(run((502, None)), forge_mod.ForgeAmbiguous), "a live 5xx may have pushed"
    assert isinstance(run(TimeoutError("read timed out")), forge_mod.ForgeAmbiguous)
    assert isinstance(run((302, None)), forge_mod.ForgeAmbiguous), "a redirect is not a refusal"
    # "Success" without a pushed transaction is not a settle (review finding 2).
    assert isinstance(run((200, {"success": True, "dry_run": True, "transaction_id": TXID})),
                      forge_mod.ForgeAmbiguous)
    assert isinstance(run((202, {"success": True})), forge_mod.ForgeAmbiguous)
    # A rehearsal pushes nothing: its failures are plain refusals.
    assert type(run(TimeoutError("x"), dry=True)) is forge_mod.ForgeError
    assert type(run((500, None), dry=True)) is forge_mod.ForgeError


def test_only_lane_keys_reach_the_settle_body():
    answer = {"quotes": [_quote(body=dict(SINGLE_BODY, dry_run=True, display_on_dexie=True,
                                          offer="x", fee_destination="ee" * 32))]}
    assert forge_mod.candidates(answer, NATIVE, CAT, 2_000_000)[0]["settlement_body"] == SINGLE_BODY
    assert forge_mod.candidates({"quotes": [_quote(body={"x": 1})]}, NATIVE, CAT, 2_000_000) == []
    assert forge_mod.candidates({"quotes": [_quote(body=dict(SINGLE_BODY, out_index="1"))]},
                                NATIVE, CAT, 2_000_000) == []


def test_candidates_survive_malformed_router_json():
    for answer in ({"quotes": "x"}, {"quotes": [{"executable": True, "settlement": "x",
                                                 "intent": "y"}]},
                   {"quotes": [dict(_quote(), intent={"offer": "x", "request": []})]},
                   {"quotes": [dict(_quote(), executable="yes")]}, [], None):
        assert forge_mod.candidates(answer, NATIVE, CAT, 2_000_000) == []
    huge = _quote(amount_out=str(2 ** 64))
    assert forge_mod.candidates({"quotes": [huge]}, NATIVE, CAT, 2_000_000) == []


def test_redirects_are_answers_not_followed():
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        status, payload = forge_mod._send(
            "GET", f"http://127.0.0.1:{srv.server_port}/api/v1/agent/markets", None, 5)
    finally:
        srv.server_close()
    assert status == 302 and payload is None


def test_reads_retry_gateway_errors_but_not_refusals(monkeypatch):
    answers = [(503, None), (200, {"success": True, "network": "testnet11"})]
    calls = []
    monkeypatch.setattr(forge_mod, "_send",
                        lambda m, u, b, t: calls.append(u) or answers.pop(0))
    out = forge_mod._read("GET", "https://r/api/v1/agent/markets", sleep=lambda s: None)
    assert out["network"] == "testnet11" and len(calls) == 2
    calls.clear()
    monkeypatch.setattr(forge_mod, "_send",
                        lambda m, u, b, t: calls.append(u) or (400, {"success": False, "error": "bad"}))
    with pytest.raises(forge_mod.ForgeError, match="bad"):
        forge_mod._read("POST", "https://r/api/v1/agent/quote", {}, sleep=lambda s: None)
    assert len(calls) == 1


def test_status_reports_tips_not_confirmation():
    def read(method, url, body=None):
        assert body == {"launcher_ids": [POOL], "spent_coin_ids": []}
        return {"success": True, "confirmed": True, "proof": "indexed tips exist",
                "detail": [{"launcher_id": POOL}]}
    out = forge_mod.status("https://r", {"launcher_ids": [POOL, "junk"]}, read=read)
    assert out["tips_spent"] is False and out["detail"] == [{"launcher_id": POOL}]
    with pytest.raises(forge_mod.ForgeError):
        forge_mod.status("https://r", {"launcher_ids": "x"}, read=read)


# ---------------------------------------------------------------- request

def test_bounds_only_schema(forge_daemon):
    d, _, router = forge_daemon
    for extra in ({"route": []}, {"responder": "https://evil"}, {"offer": "x"},
                  {"receive_address": "txch1x"}, {"settlement": {}}):
        assert d.rt_forge_swap(_swap(**extra), "m")["ok"] is False, extra
    for missing in ("asset_in", "min_amount_out_mojos", "fee_mojos"):
        p = _swap()
        del p[missing]
        assert d.rt_forge_swap(p, "m")["ok"] is False, missing
    assert d.rt_forge_swap(_swap(fee_mojos=0), "m")["ok"] is False
    assert d.rt_forge_swap(_swap(asset_out="native"), "m")["ok"] is False
    assert d.rt_forge_swap(_swap(asset_out="nft:" + "ab" * 32), "m")["ok"] is False
    assert d.rt_forge_swap(_swap(asset_out=NATIVE), "m")["ok"] is False
    assert d.rt_forge_swap(_swap(amount_in_mojos="2000000"), "m")["ok"] is False
    assert d.rt_forge_swap(_swap(chain="evm-8453"), "m")["ok"] is False
    assert d.queue == {} and router.settles == []


def test_fee_capped_by_the_forge_cap_not_the_offer_cap(forge_daemon):
    d, _, router = forge_daemon
    # 6e9 is far over the plain-offer cap (5e7) and under the Forge cap (1e10).
    _queued(d, router)
    out = d.rt_forge_swap(_swap(fee_mojos=10_000_000_001), "m")
    assert out["ok"] is False and "forge_max_fee_mojos" in out["error"]


def test_always_queued_even_under_auto_approve(forge_daemon):
    d, fake, router = forge_daemon
    d.policy = Policy(auto_approve_below={("chia-testnet", "native"): 10**15,
                                          ("chia-testnet", CAT): 10**15},
        daily_velocity_cap={("chia-testnet", "native"): 10**40, ("chia-testnet", CAT): 10**40})
    qid = _queued(d, router)
    assert fake.made == []
    item = next(q for q in d._decoded_queue() if q["queue_id"] == qid)
    assert item["kind"] == "forge_swap"
    assert item["give"] == [{"asset": "native", "amount_mojos": 2_000_000}]
    # 2% under the quote of 600, not the requester's looser 550
    assert item["take_at_least"] == [{"asset": CAT, "amount_mojos": 588}]
    assert item["requester_min_out_mojos"] == 550
    assert item["router"] == TESTNET_ROUTER and item["network"] == "testnet11"
    assert item["expected_out_mojos"] == 600 and item["price_impact_bps"] == 14
    assert item["receive_address"]


def test_denied_by_cap_counts_the_fee(forge_daemon):
    d, _, router = forge_daemon
    d.policy = Policy(per_spend_cap={("chia-testnet", "native"): FEE})
    out = d.rt_forge_swap(_swap(), "m")
    assert out["decision"] == "denied", "2_000_000 given + the fee is over the cap"


def test_wrong_network_router_is_refused(forge_daemon):
    d, _, router = forge_daemon
    router.network = "mainnet"
    out = d.rt_forge_swap(_swap(), "m")
    assert out["ok"] is False and "serves 'mainnet'" in out["error"]


def test_not_queued_when_the_route_pays_below_the_minimum(forge_daemon):
    d, _, router = forge_daemon
    out = d.rt_forge_swap(_swap(min_amount_out_mojos=601), "m")
    assert out["ok"] is False and "below min_amount_out_mojos" in out["error"]
    assert d.queue == {}


def test_mainnet_needs_the_separate_flag(forge_daemon):
    d, _, router = forge_daemon
    out = d.rt_forge_swap(_swap(chain="chia-mainnet"), "m")
    assert out["ok"] is False and "mainnet_submit_enabled" in out["error"]
    assert router.reads == []


def test_the_fee_is_priced_at_the_wallets_own_rate(forge_daemon):
    # Testnet11 live run, 2026-10-17: the wallet was fee-exempt, the sizing priced the
    # public 3%, and the lane (rating the offer by its own coins) refused the ask.
    d, fake, router = forge_daemon
    _queued(d, router)
    own = d._forge_rate_addresses("chia-testnet")
    assert own and all(a.startswith("txch1") for a in own)
    # Standard addresses only: a proof cannot cover a legacy one.
    from spellbook import chia_sign
    assert [chia_sign.puzzle_hash_for_address(a).hex() for a in own] == \
        d._own_puzzle_hashes("chia-testnet")[0][:len(own)]
    assert len(own) * 2 == len(d._own_puzzle_hashes("chia-testnet")[0])
    quote_body = next(b for m, u, b in router.reads if u.endswith("/api/v1/agent/quote"))
    assert quote_body["addresses"] == own
    assert router.sizes[-1]["addresses"] == own


def _verified(proof, network="testnet11"):
    """The checks the router's verify_proof makes (forge-ui forge_fee_identity.py)."""
    import hashlib
    from blspy import AugSchemeMPL, G1Element, G2Element
    from spellbook import chia_sign

    def digest(items):
        return hashlib.sha256(",".join(sorted(items)).encode()).hexdigest()
    fields = dict(line.split(":", 1) for line in proof["message"].splitlines()
                  if ":" in line)
    assert proof["message"].startswith("The Forge - fee rate\n")
    assert fields["Network"].strip() == network
    assert fields["Keys"].strip() == digest(proof["keys"])
    assert fields["Payers"].strip() == digest(proof["payers"])
    signed = chia_sign.sha256tree(
        (b"Chia Signed Message", proof["message"].encode()))
    return AugSchemeMPL.aggregate_verify(
        [G1Element.from_bytes(bytes.fromhex(k)) for k in proof["keys"]],
        [signed] * len(proof["keys"]),
        G2Element.from_bytes(bytes.fromhex(proof["signature"])))


def test_an_nft_holder_proves_its_rate_only_after_approval(forge_daemon):
    d, fake, router = forge_daemon
    router.holding = lambda keys: [keys[3], keys[0]]
    qid = _queued(d, router)
    assert router.proofs == [], "nothing is signed for an unapproved swap"
    assert router.sizes[-1]["accept_unproven_rate"] is True
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert out["ok"] is True, out
    assert len(router.proofs) == 1
    proof = router.proofs[0]
    assert proof["scheme"] == "chip0002" and _verified(proof)
    # It vouches for every address the offer can spend from, and the keys are
    # the ones behind the wallet's own addresses.
    own, index = d._own_puzzle_hashes("chia-testnet")
    assert proof["payers"] == own
    from spellbook import chia_sign
    assert [index[chia_sign.puzzle_hash_for_synthetic_pk(
        bytes.fromhex(k)).hex()] for k in proof["keys"]] == [3, 0]
    expires = proof["message"].rsplit("Expires: ", 1)[1]
    import calendar
    left = calendar.timegm(time.strptime(expires, "%Y-%m-%dT%H:%M:%SZ")) - time.time()
    assert d._forge_offer_ttl() < left <= d._forge_offer_ttl() + 600
    assert "accept_unproven_rate" not in router.sizes[-1]


def test_a_wallet_without_a_discount_signs_no_proof(forge_daemon):
    d, _, router = forge_daemon
    out = d.rt_queue_approve({"queue_id": _queued(d, router)}, "human")
    assert out["ok"] is True, out
    assert router.proofs == []


def test_a_refused_fee_proof_says_so_and_makes_no_offer(forge_daemon):
    d, fake, router = forge_daemon
    router.holding = lambda keys: [keys[0]]
    router.proof_error = "the proof did not verify"
    out = d.rt_queue_approve({"queue_id": _queued(d, router)}, "human")
    assert out["ok"] is False
    assert "fee proof: the proof did not verify" in out["error"]
    assert "claim the NFT rate" in out["error"]
    assert fake.made == [] and router.settles == []


def test_a_router_cannot_ask_for_a_key_that_is_not_ours(forge_daemon):
    d, fake, router = forge_daemon
    router.holding = ["ab" * 48]
    out = d.rt_queue_approve({"queue_id": _queued(d, router)}, "human")
    assert out["ok"] is False and "not ours" in out["error"]
    assert router.proofs == [] and fake.made == []


# -------------------------------------------------------------- execution

def test_approve_makes_the_offer_rehearses_and_settles_once(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    approved = d.queue[qid]["params"]["receive_address"]
    router.sized = 640                             # the fresh sizing pays more
    before = int(time.time())
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert out["ok"] is True, out
    offered, requested, fee = fake.made[0]
    # The whole amount goes in (not the quote's net entry); the ask is the router's
    # wallet-built sizing: the payout less its fee.
    assert offered == [{"asset": "native", "amount_mojos": 2_000_000}]
    assert requested == [{"asset": CAT, "amount_mojos": 640}], "asks the fresh sizing"
    assert router.sizes[-1]["amount_in"] == "2000000"
    assert fee == FEE
    assert fake.last_make["receive_address"] == approved, "pays this wallet"
    expires = fake.last_make["expires_at_second"]
    assert before + 120 <= expires <= int(time.time()) + 600
    assert [s["dry_run"] for s in router.settles] == [True, False]
    assert all(s == dict(SINGLE_BODY, offer="OFFERoid1", dry_run=s["dry_run"])
               for s in router.settles)
    assert out["tx_hash"] == TXID and out["offer_id"] == "oid1"
    assert out["watch"]["spent_coin_ids"] == ["ee" * 32]
    assert d.spent_last_24h("chia-testnet", "native") == 2_000_000 + FEE


def test_execution_refuses_below_the_approved_minimum(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    router.sized = 587
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert out["ok"] is False and "below the approved minimum" in out["error"]
    assert fake.made == [] and router.settles == []
    assert d._forge_open_offers() == {}


def test_a_token_minimum_cannot_loosen_the_quote(forge_daemon):
    """The requester asks for 1; the offer still has to pay near the quote."""
    d, fake, router = forge_daemon
    qid = _queued(d, router, min_amount_out_mojos=1)
    assert d.queue[qid]["params"]["requested"][0]["amount_mojos"] == 588
    router.sized = 1
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert out["ok"] is False and "nothing was signed" in out["error"]
    assert fake.made == [] and router.settles == []
    # A requester may be stricter.
    router.sized = 600
    qid = _queued(d, router, min_amount_out_mojos=599)
    assert d.queue[qid]["params"]["requested"][0]["amount_mojos"] == 599


def test_an_item_queued_by_an_older_version_is_held_to_its_quote(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    p = d.queue[qid]["params"]
    p["requested"][0]["amount_mojos"] = 1  # what 0.3.3 stored
    router.sized = 587
    assert d.rt_queue_approve({"queue_id": qid}, "human")["ok"] is False
    qid = _queued(d, router)
    d.queue[qid]["params"]["_forge"].pop("expected_out_mojos")
    assert "re-request" in d.rt_queue_approve({"queue_id": qid}, "h")["error"]
    assert fake.made == []


def test_quote_drop_setting(forge_daemon):
    d, _, _ = forge_daemon
    d.chia_cfg["forge_max_quote_drop_bps"] = 0
    assert d._forge_floor(601) == 601
    d.chia_cfg["forge_max_quote_drop_bps"] = 100
    assert d._forge_floor(601) == 595  # 594.99 rounds up
    for bad in (-1, 1001, "200", True, None):
        d.chia_cfg["forge_max_quote_drop_bps"] = bad
        with pytest.raises(Exception):
            d._forge_floor(601)


def test_execution_refuses_a_router_changed_since_approval(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    d.chia_cfg = dict(d.chia_cfg, forge_responders={"testnet11": "https://other.example"})
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert out["ok"] is False and "re-request" in out["error"]
    assert fake.made == [] and router.settles == []


def _assert_left_open(d, router, out, settles):
    """Review finding 1: once the offer has left, any outcome short of a
    proven settle is unknown, counted, and blocks a second swap of the pair."""
    assert out["decision"] == "approved-submit-unknown", out
    assert "oid1" in out["note"] and "offer_cancel" in out["note"]
    assert len(router.settles) == settles
    assert d.spent_last_24h("chia-testnet", "native") == 2_000_000 + FEE
    assert "oid1" in d._forge_open_offers()
    again = d.rt_forge_swap(_swap(), "muse")
    assert again["ok"] is False and "oid1" in again["error"]


def test_refused_rehearsal_leaves_the_offer_open(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    router.settle_script = [(409, {"success": False, "error": "pool pays 5, trader asks 6"})]
    _assert_left_open(d, router, d.rt_queue_approve({"queue_id": qid}, "human"), 1)


def test_fee_under_the_node_floor_never_goes_live(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    router.settle_script = [(200, {"success": True, "dry_run": True,
                                   "result": {"cost": 2_000_000_000}})]
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert "floor" in out["note"]
    _assert_left_open(d, router, out, 1)


def test_malformed_rehearsal_is_unknown_not_a_crash(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    router.settle_script = [(200, {"success": True, "result": "ok"}),
                            (202, "not json")]
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    _assert_left_open(d, router, out, 2)


def test_ambiguous_settle_is_unknown_with_its_watch_and_not_resent(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    watch = {"launcher_ids": [POOL], "spent_coin_ids": ["ee" * 32]}
    router.settle_script = [None, (503, {"success": False, "ambiguous": True,
                                         "code": "FORGE_PUSH_PENDING",
                                         "transaction_id": TXID, "watch": watch})]
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    assert out["tx_hash"] == TXID and out["watch"] == watch
    _assert_left_open(d, router, out, 2)
    assert d.rt_queue_approve({"queue_id": qid}, "human")["ok"] is False


def test_live_refusal_leaves_the_offer_open(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    router.settle_script = [None, (409, {"success": False, "error": "pool pays 5, trader asks 6"})]
    _assert_left_open(d, router, d.rt_queue_approve({"queue_id": qid}, "human"), 2)


def test_open_offer_expires_and_frees_the_pair(forge_daemon, monkeypatch):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    router.settle_script = [None, (409, {"success": False, "error": "refused"})]
    d.rt_queue_approve({"queue_id": qid}, "human")
    later = time.time() + 3601
    monkeypatch.setattr(time, "time", lambda: later)
    assert d._forge_open_offers() == {}
    assert d.rt_forge_swap(_swap(), "muse")["decision"] == "queued"


def test_forge_status_needs_the_wallets_own_offer_completed(forge_daemon):
    d, fake, router = forge_daemon
    qid = _queued(d, router)
    out = d.rt_queue_approve({"queue_id": qid}, "human")
    st = {"chain": "chia-testnet", "offer_id": out["offer_id"], "watch": out["watch"]}
    # Pool tips spent, but the wallet's own offer not completed: another
    # trader's swap could have spent them (review finding 4).
    res = d.rt_forge_status(st, "m")
    assert res["pool_tips_spent"] is True and res["confirmed"] is False
    fake.records["oid1"]["status"] = "completed"
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is True and res["offer_status"] == "completed"
    assert d._forge_open_offers() == {}, "a completed offer is no longer open"
    # The wallet's proof stands on its own: on a live testnet11 split the trade
    # landed and paid exactly while the router's watch still named an unspent coin.
    router.status_answer = {"success": True, "confirmed": False, "proof": "pre-trade tips spent"}
    res = d.rt_forge_status(st, "m")
    assert res["confirmed"] is True and res["pool_tips_spent"] is False
    fake.records["oid1"]["status"] = "cancelled"
    assert d.rt_forge_status(st, "m")["confirmed"] is False
    assert d.rt_forge_status({"chain": "chia-testnet", "watch": out["watch"]}, "m")["ok"] is False
    assert d.rt_forge_status(dict(st, x=1), "m")["ok"] is False


def test_approval_card_fields_are_typed(forge_daemon):
    d, fake, router = forge_daemon
    q = _quote()
    q["intent"].update(price_impact_bps="0 (trust me)", total_fee_bps=10**20,
                       route=[{"pool": "<b>", "in": NATIVE, "out": CAT}, "x"] * 10)
    router.quotes = [q]
    qid = _queued(d, router)
    item = next(i for i in d._decoded_queue() if i["queue_id"] == qid)
    assert item["price_impact_bps"] is None and item["total_fee_bps"] is None
    assert len(item["route"]) <= 8
    assert all(set(h) <= {"pool", "in", "out"} and "pool" not in h for h in item["route"])
