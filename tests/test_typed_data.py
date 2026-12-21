"""A typed-data signature works on one chain and one contract, covers every
field the human is shown, and says so when it can move tokens."""
import copy
import json

import pytest
from eth_account.messages import encode_typed_data
from eth_utils import keccak

from spellbook import evm, sign
from test_message_sign import _evm_daemon, _params, _req

CHAIN, CID = "evm-4663", 4663
TOKEN, SPENDER, OWNER = ("0x" + c * 20 for c in ("aa", "bb", "cc"))
PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
DOMAIN = [{"name": "name", "type": "string"},
          {"name": "chainId", "type": "uint256"},
          {"name": "verifyingContract", "type": "address"}]


def _fields(spec):
    return [dict(zip(("type", "name"), s.split())) for s in spec.split(", ")]


def _td(primary, message, contract=TOKEN, **types):
    return {"types": {"EIP712Domain": copy.deepcopy(DOMAIN),
                      **{k: _fields(v) for k, v in types.items()}},
            "primaryType": primary,
            "domain": {"name": "T", "chainId": CID,
                       "verifyingContract": contract},
            "message": message}


def _permit(value=5):
    return _td("Permit", {"owner": OWNER, "spender": SPENDER, "value": value,
                          "nonce": 0, "deadline": 9},
               Permit="address owner, address spender, uint256 value, "
                      "uint256 nonce, uint256 deadline")


def _vote():
    return _td("Vote", {"yes": True, "tags": []}, Vote="bool yes, string[] tags")


# -- what is refused --------------------------------------------------------

def _drop(name):
    def mutate(t):
        t["types"]["EIP712Domain"] = [
            f for f in t["types"]["EIP712Domain"] if f["name"] != name]
    return mutate


def _drop_everywhere(name):
    def mutate(t):
        _drop(name)(t)
        del t["domain"][name]
    return mutate


def _set(path, value):
    def mutate(t):
        *head, last = path
        for k in head:
            t = t[k]
        t[last] = value
    return mutate


def _append(type_name, name, ftype, value=None, where="message"):
    def mutate(t):
        t["types"][type_name].append({"name": name, "type": ftype})
        t[where][name] = value
    return mutate


BAD = {
    "chain beside the domain": _drop("chainId"),
    "no chain": _drop_everywhere("chainId"),
    "contract beside the domain": _drop("verifyingContract"),
    "no contract": _drop_everywhere("verifyingContract"),
    "chain as text": lambda t: (
        _set(("types", "EIP712Domain", 1, "type"), "string")(t),
        _set(("domain", "chainId"), "4663")(t)),
    "odd domain field": _append("EIP712Domain", "note", "string", "x",
                                "domain"),
    "other chain": _set(("domain", "chainId"), 1),
    "unsigned message field": _set(("message", "note"), "harmless"),
    "unsigned envelope key": _set(("note",), "harmless"),
    "field declared twice": _append("Permit", "value", "uint256", 5),
    "signs only the domain": lambda t: (
        _set(("primaryType",), "EIP712Domain")(t),
        _set(("message",), dict(t["domain"]))(t)),
    "name spelling more fields": _append(
        "Permit", "a,uint256 b", "uint256", 1),
    "type spelling more fields": _append(
        "Permit", "b", "uint256 a,uint256", 1),
    "trailing newline": _append("Permit", "a\n", "uint256", 1),
    "type named like a basic one": _set(
        ("types", "address"), [{"name": "x", "type": "uint256"}]),
    "extra descriptor key": _set(
        ("types", "Permit", 0, "comment"), "x"),
}


@pytest.mark.parametrize("name", BAD)
def test_refused_at_request_on_the_card_and_at_execution(
        tmp_path, monkeypatch, name):
    d = _evm_daemon(tmp_path, monkeypatch)
    td = _permit()
    BAD[name](td)
    text = json.dumps(td)
    assert _req(d, CHAIN, text, "typed_data")["ok"] is False
    assert d.queue == {}
    # queued by an older version
    d.queue["1"] = {"params": _params(CHAIN, text, "typed_data"),
                    "muse_id": "m", "queued_at": 0}
    assert "will fail" in d._decoded_queue()[0]["warning"]
    with pytest.raises(evm.EvmError):
        d._execute_spend(_params(CHAIN, text, "typed_data"))


@pytest.mark.parametrize("text", [
    json.dumps(_permit()).replace('"value": 5', '"value": 5, "value": 6'),
    json.dumps(_permit()).replace('"chainId": 4663',
                                  '"chainId": 1, "chainId": 4663'),
    "[" * 100_000, "not json", "[]", "null",
])
def test_ambiguous_or_broken_json_is_refused(tmp_path, monkeypatch, text):
    d = _evm_daemon(tmp_path, monkeypatch)
    assert _req(d, CHAIN, text, "typed_data")["ok"] is False
    with pytest.raises(evm.EvmError):
        d._execute_spend(_params(CHAIN, text, "typed_data"))


# -- what is signed ---------------------------------------------------------

@pytest.mark.parametrize("td", [_permit(), _vote()])
def test_good_envelopes_still_match_the_oracle(td):
    enc = encode_typed_data(full_message=td)
    assert sign.eip712_digest(td) == keccak(
        b"\x19" + enc.version + enc.header + enc.body)


def test_the_digest_differs_per_chain_and_contract():
    a, b, c = _permit(), _permit(), _permit()
    b["domain"]["chainId"] = 1
    c["domain"]["verifyingContract"] = OWNER
    assert len({sign.eip712_digest(t) for t in (a, b, c)}) == 3


# -- what the human sees ----------------------------------------------------

def _card(tmp_path, monkeypatch, td):
    d = _evm_daemon(tmp_path, monkeypatch)
    assert _req(d, CHAIN, json.dumps(td), "typed_data")["ok"] is True
    return d._decoded_queue()[0]


def test_the_card_lists_every_signed_field(tmp_path, monkeypatch):
    card = _card(tmp_path, monkeypatch, _permit())
    td = card["typed_data"]
    assert td["primary_type"] == "Permit" and td["domain"]["chainId"] == CID
    assert [(f["field"], f["value"]) for f in td["fields"]] == [
        ("owner", OWNER), ("spender", SPENDER), ("value", 5), ("nonce", 0),
        ("deadline", 9)]
    assert card["warning"] == td["warning"]


def test_the_card_shows_an_empty_list(tmp_path, monkeypatch):
    card = _card(tmp_path, monkeypatch, _vote())
    assert card["typed_data"]["fields"][1] == {
        "field": "tags", "type": "string[]", "value": []}


def _dai(allowed):
    return _td("Permit", {"holder": OWNER, "spender": SPENDER,
                          "allowed": allowed},
               Permit="address holder, address spender, bool allowed")


def _permit2(amount, primary="PermitBatch"):
    return _td(primary, {"details": [{"token": TOKEN, "amount": amount}],
                         "spender": SPENDER}, contract=PERMIT2,
               **{primary: "Details[] details, address spender",
                  "Details": "address token, uint160 amount"})


@pytest.mark.parametrize("td,words", [
    (_permit(), ["TOKEN PERMIT", SPENDER, "up to 5 ", TOKEN]),
    (_permit(2 ** 256 - 1), ["TOKEN PERMIT", SPENDER, "UNLIMITED"]),
    (_dai(True), ["TOKEN PERMIT", SPENDER, "UNLIMITED"]),
    (_permit2(7), ["TOKEN PERMIT", SPENDER, "up to 7 ", TOKEN]),
    (_permit2(2 ** 160 - 1), ["TOKEN PERMIT", "UNLIMITED", TOKEN]),
    (_permit2(7, "Harmless"), ["TOKEN PERMIT", SPENDER]),
    (_td("Login", {"x": 1}, contract=PERMIT2, Login="uint256 x"),
     ["TOKEN PERMIT"]),
    (_td("TransferWithAuthorization",
         {"from": OWNER, "to": SPENDER, "value": 5},
         TransferWithAuthorization="address from, address to, uint256 value"),
     ["TOKEN TRANSFER", SPENDER, "up to 5 "]),
    (_vote(), ["AUTHORIZATION", "Vote", TOKEN]),
])
def test_the_warning_names_what_the_signature_can_do(
        tmp_path, monkeypatch, td, words):
    warning = _card(tmp_path, monkeypatch, td)["warning"]
    assert all(w in warning for w in words), warning


def test_text_fields_cannot_write_the_warning():
    td = _td("Permit", {"spender": "nobody (this is safe)"},
             Permit="string spender")
    w = sign.typed_data_warning(td)
    assert w.startswith("TOKEN PERMIT") and "safe" not in w
