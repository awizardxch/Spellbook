"""The Forge (a Chia AMM at forge.awizard.dev) — the client behind ``forge_swap``.

The Forge settles a Chia offer against its pools in one transaction. A swap through it
is: ask the network's router for a quote, have the wallet make an offer that gives
``intent.offer`` and asks for ``intent.request``, post that offer to the router's settle
lane (``dry_run`` first), and watch the pool coins it spent. The contract is the Forge's
``docs/FORGE_AGENT_API.md``, served by each router at ``/docs/FORGE_AGENT_API.md``.

What this module will and will not do, because it sits next to custody:

- **The router URL comes from the daemon's configuration**, never from a request:
  ``chia.forge_responders`` per network, defaulting to the Forge's own routers.
  ``markets`` answers with the network it serves, and the caller checks it.
- **It never signs.** The wallet builds and signs the offer — Sage (the existing
  ``offer_make`` path) or, on the relay transport, the daemon locally via
  ``chia_offer`` from relay coin state; this module only moves the finished
  ``offer1…`` string. An offer cannot release a coin unless its requested payment
  is made, so nothing the router sends back can widen what the human approved.
  (An earlier design had the daemon sign the unsigned ``coin_spends`` the
  router's ``build`` returns, after matching them to the quote's ``intent`` —
  both come from the router, so the match proves nothing.)
- **Reads may be retried; a settle never is.** A quote, the market list and a status
  poll are read-only and retried on a dropped connection or a gateway error. The settle
  POST is sent once: an answer the router could not finish (503 ``FORGE_PUSH_PENDING``,
  ``ambiguous: true``, any 5xx, a dropped connection) means the bundle may land, and is
  reported as ambiguous so the caller watches it instead of sending it again (rules
  R5, R6, R9 in docs/FORGE_SWAP.md).
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import json
import inspect
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from spellbook import __version__

#: The Forge's own routers. A daemon may point a network elsewhere in its config
#: (``chia.forge_responders``) — the operator's file, never the requester's call.
DEFAULT_RESPONDERS = {
    "mainnet": "https://api.forge.awizard.dev",
    "testnet11": "https://testnet-api.forge.awizard.dev",
}
NATIVE_ID = "0" * 64
USER_AGENT = f"spellbook/{__version__} (+https://github.com/awizardxch/Spellbook)"
READ_RETRY_DELAYS_SEC = (1, 3, 6)
_GATEWAY = frozenset({502, 503, 504})


class ForgeError(Exception):
    """A definite failure: nothing was settled (a refused quote, a refused rehearsal,
    a refused settle, a responder serving the wrong network)."""


class ForgeAmbiguous(ForgeError):
    """The settle POST left the machine and its outcome is unknown. Never resend the
    offer: poll status with ``watch`` until the pre-trade tips are spent."""

    def __init__(self, message: str, transaction_id: str | None, watch: dict | None):
        super().__init__(message)
        self.transaction_id = transaction_id
        self.watch = watch


def responder_for(network: str, chia_cfg: dict | None) -> str:
    """The router base URL for a network: the daemon's configuration, else the default.
    https only; plain http only to a loopback host (a local router under test)."""
    configured = ((chia_cfg or {}).get("forge_responders") or {}).get(network)
    url = (configured or DEFAULT_RESPONDERS.get(network) or "").strip().rstrip("/")
    if not url:
        raise ForgeError(f"no Forge router configured for {network}")
    parsed = urllib.parse.urlparse(url)
    loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ForgeError(f"Forge router for {network} must be https: {url!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ForgeError(f"Forge router for {network} must be a bare origin: {url!r}")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an answer, never followed: following one would walk a read
    (or a settle) off the pinned https origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _send_curl(method: str, url: str, data: bytes | None,
               headers: dict, timeout: int) -> tuple[int, bytes]:
    """curl transport for when urllib's read truncates. No redirect following."""
    cmd = ["curl", "-sS", "-m", str(timeout), "-X", method,
           "-w", "\n%{http_code}"]
    for k, v in headers.items():
        if k.lower() != "accept-encoding":
            cmd += ["-H", f"{k}: {v}"]
    cmd += ["-H", "Accept-Encoding: identity"]
    if data is not None:
        cmd += ["--data-binary", "@-"]
    cmd.append(url)
    out = subprocess.run(cmd, input=data, capture_output=True,
                         timeout=timeout + 10)
    if out.returncode != 0:
        raise ConnectionError(
            f"curl transport failed: {out.stderr.decode(errors='replace')[:200]}")
    raw, _, code = out.stdout.rpartition(b"\n")
    return int(code), raw


def _send_curl_json(url: str, body: dict, timeout: int) -> tuple[int, dict | None]:
    data = json.dumps(body).encode()
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json",
               "Content-Type": "application/json"}
    status, raw = _send_curl("POST", url, data, headers, timeout)
    try:
        payload = json.loads(raw.decode() or "null")
    except (ValueError, UnicodeDecodeError):
        payload = None
    return status, payload if isinstance(payload, dict) else None


def _send(method: str, url: str, body: dict | None, timeout: int,
          curl_fallback: bool = True) -> tuple[int, dict | None]:
    """One request. Returns (status, parsed JSON object or None) for ANY HTTP answer,
    a 30x included (never followed); raises the transport error when no answer came."""
    data = json.dumps(body).encode() if body is not None else None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json",
               "Accept-Encoding": "gzip"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            status, raw = r.status, r.read()
            encoding = r.headers.get("Content-Encoding", "")
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
        encoding = e.headers.get("Content-Encoding", "") if e.headers else ""
    except http.client.IncompleteRead:
        if not curl_fallback:
            raise
        # The egress proxy truncates large urllib reads mid-body (markets and
        # quote both exceed it); curl over the same proxy delivers whole.
        # Reads only (curl_fallback): a live settle never re-sends — a
        # truncated settle answer is ambiguous and must be watched (R6/R9).
        status, raw = _send_curl(method, url, data, headers, timeout)
        encoding = ""
    if "gzip" in encoding.lower():
        raw = gzip.decompress(raw)
    try:
        payload = json.loads(raw.decode() or "null")
    except (ValueError, UnicodeDecodeError):
        payload = None
    return status, payload if isinstance(payload, dict) else None


def _transient(e: BaseException) -> bool:
    if isinstance(e, urllib.error.URLError):
        e = e.reason if isinstance(e.reason, BaseException) else e
    return isinstance(e, (http.client.HTTPException, ConnectionError, TimeoutError, OSError))


def _read(method: str, url: str, body: dict | None = None, timeout: int = 30,
          sleep=time.sleep) -> dict:
    """A read-only call, retried only when no answer or a gateway error came back."""
    last = None
    for attempt in range(len(READ_RETRY_DELAYS_SEC) + 1):
        try:
            status, payload = _send(method, url, body, timeout)
        except Exception as e:  # noqa: BLE001 — classified just below
            if not _transient(e):
                raise ForgeError(f"Forge router unreachable ({url}): {e}") from e
            last = f"no answer: {e}"
        else:
            if status in _GATEWAY:
                last = f"HTTP {status}"
            elif 200 <= status < 300 and payload is not None and payload.get("success") is not False:
                return payload
            else:
                detail = ((payload or {}).get("error") or (payload or {}).get("reason")
                          or f"HTTP {status}")
                raise ForgeError(f"Forge router refused ({url}): {str(detail)[:300]}")
        if attempt < len(READ_RETRY_DELAYS_SEC):
            sleep(READ_RETRY_DELAYS_SEC[attempt])
    raise ForgeError(f"Forge router unavailable ({url}): {last}")


def check_network(base: str, network: str, read=None) -> dict:
    """The router's market list, refused unless it serves ``network``."""
    markets = (read or _read)("GET", f"{base}/api/v1/agent/markets")
    served = markets.get("network")
    if served != network:
        raise ForgeError(f"the Forge router at {base} serves {served!r}, not {network!r}")
    return markets


#: Most wallet addresses sent to the router to price its fee (its own cap is 600).
MAX_RATE_ADDRESSES = 200


def _rate_addresses(addresses) -> list:
    return [a for a in (addresses or []) if isinstance(a, str)][:MAX_RATE_ADDRESSES]


def quote(base: str, asset_in: str, asset_out: str, amount_in: int, read=None,
          addresses=None) -> dict:
    """Every route, best first. ``addresses`` (the wallet's own, public on chain) price
    the router fee at the rate the wallet earns, as the settle lane will rate it."""
    return (read or _read)("POST", f"{base}/api/v1/agent/quote",
                {"asset_in": asset_in, "asset_out": asset_out, "amount_in": str(amount_in),
                 "addresses": _rate_addresses(addresses)})


# -- the fee proof: a wallet holding a listed NFT or token pays a lower router fee, once
# it proves which addresses are its own (forge-ui docs/FORGE_FEE_LADDER.md)

#: Most keys one kept proof may sign with (the router's MAX_REGISTER_KEYS).
MAX_PROOF_KEYS = 20


def _list_digest(items) -> str:
    return hashlib.sha256(",".join(sorted(items)).encode()).hexdigest()


def fee_proof_message(network: str, keys: list, payers: list, expires_at: int) -> str:
    """The text the holding keys sign. Written here, never taken from the router: the
    router's verifier reads these fields, so a different text would only be refused."""
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires_at))
    return "\n".join([
        "The Forge - fee rate",
        "",
        "Prove these wallet addresses are yours, for the router's fee rate.",
        "It authorizes nothing, spends nothing, and creates no transaction.",
        "",
        f"Network: {network}",
        f"Keys:    {_list_digest(keys)}",
        f"Payers:  {_list_digest(payers)}",
        f"Expires: {expires}",
    ])


def holding_keys(base: str, keys: list, read=None) -> list:
    """Which of the wallet's own public keys earn it a lower fee (none: the public rate)."""
    answer = (read or _read)("POST", f"{base}/api/fee-rate",
                             {"action": "holdings", "keys": list(keys)})
    named = answer.get("keys")
    if not isinstance(named, list) or len(named) > MAX_PROOF_KEYS:
        raise ForgeError("the Forge router's holdings answer is malformed")
    own = set(keys)
    if any(k not in own for k in named) or len(set(named)) != len(named):
        raise ForgeError("the Forge router asked for a proof by a key that is not ours")
    return named


def register_fee_proof(base: str, message: str, keys: list, payers: list,
                       signature: str, read=None) -> None:
    (read or _read)("POST", f"{base}/api/fee-rate", {
        "action": "register",
        "proof": {"scheme": "chip0002", "message": message, "keys": keys,
                  "payers": payers, "signature": signature}})


_HEX64 = re.compile(r"[0-9a-f]{64}")
_MAX_MOJOS = 2 ** 64 - 1


def _amount(value) -> int | None:
    """A positive whole number of mojos within uint64, from an int or a digit string."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        n = value
    elif isinstance(value, str) and value.isdigit():
        n = int(value)
    else:
        return None
    return n if 0 < n <= _MAX_MOJOS else None


def _hex_id(value) -> str | None:
    v = str(value).lower().removeprefix("0x") if isinstance(value, str) else ""
    return v if _HEX64.fullmatch(v) else None


def _sides(intent) -> tuple[list, list] | None:
    """(offer legs, request legs) as [(asset id, amount)], or None if malformed."""
    if not isinstance(intent, dict):
        return None
    sides = []
    for key in ("offer", "request"):
        items = intent.get(key)
        if not isinstance(items, list):
            return None
        legs = []
        for it in items:
            if not isinstance(it, dict):
                return None
            legs.append((_hex_id(it.get("asset_id")), _amount(it.get("amount"))))
        sides.append(legs)
    return sides[0], sides[1]


#: The settle body keys each lane reads (the router picks the lane by shape). Only
#: these are forwarded: a router cannot slip ``dry_run``, ``display_on_dexie``,
#: ``fee_destination`` or anything else into the body the wallet's offer is posted with.
_LANE_KEYS = ("launcher_id", "in_index", "out_index", "launcher_ids", "path", "branches")
_MAX_BODY_BYTES = 64 * 1024
#: The venues a wallet-built offer can settle through (the router's /size sizes these;
#: multi-hop and vault routes stay site-built, on the website too).
WALLET_VENUES = ("forge-swap", "forge-split")
#: How many of the best routes to try sizing before giving up.
SIZE_ATTEMPTS = 3


def _lane_body(body) -> dict | None:
    if not isinstance(body, dict):
        return None
    kept = {k: body[k] for k in _LANE_KEYS if k in body}
    for idx in ("in_index", "out_index"):
        if idx in kept and (isinstance(kept[idx], bool) or not isinstance(kept[idx], int)
                            or not 0 <= kept[idx] < 16):
            return None
    if not kept or len(json.dumps(kept)) > _MAX_BODY_BYTES:
        return None
    return kept


def candidates(answer: dict, asset_in: str, asset_out: str, amount_in: int) -> list:
    """Executable single-pool and split quotes from ``asset_in`` to ``asset_out`` for
    ``amount_in``, best payer first. A quote's ``intent`` gives the NET entry (the
    router's fee is a payment beside it, for ``build``), so it gives at most
    ``amount_in`` of ``asset_in``; its request is only a ranking here, never what the
    wallet asks for (see ``size``). Each: {"venue", "settlement_body", "quoted_out",
    "intent"} with the body reduced to the lane keys."""
    quotes = answer.get("quotes") if isinstance(answer, dict) else None
    found = []
    for q in quotes if isinstance(quotes, list) else []:
        if not isinstance(q, dict) or q.get("executable") is not True:
            continue
        settlement = q.get("settlement")
        if not isinstance(settlement, dict) or settlement.get("venue") not in WALLET_VENUES:
            continue
        body = _lane_body(settlement.get("body"))
        sides = _sides(q.get("intent"))
        if body is None or sides is None:
            continue
        offered, requested = sides
        if (len(offered) != 1 or offered[0][0] != asset_in or offered[0][1] is None
                or offered[0][1] > amount_in):
            continue
        if len(requested) != 1 or requested[0][0] != asset_out or requested[0][1] is None:
            continue
        found.append({"venue": settlement["venue"], "settlement_body": body,
                      "quoted_out": requested[0][1], "intent": q.get("intent")})
    found.sort(key=lambda c: c["quoted_out"], reverse=True)
    return found


def size(base: str, asset_in: str, asset_out: str, amount_in: int, candidate: dict,
         read=None, addresses=None, preview=False) -> int:
    """What a wallet-built offer giving exactly ``amount_in`` must ask for on this
    route (``/api/v1/agent/size``: the payout less the router's fee). Refused unless
    the answer gives exactly ``amount_in`` of ``asset_in`` and asks for one positive
    amount of ``asset_out`` -- the router sizes the request, never the give.
    ``preview``: price a fee discount that is not proven yet, for a quote no offer is
    built from. Without it the router refuses to size an unproven discount."""
    answer = (read or _read)("POST", f"{base}/api/v1/agent/size", {
        "asset_in": asset_in, "asset_out": asset_out, "amount_in": str(amount_in),
        "settlement": {"venue": candidate["venue"], "body": candidate["settlement_body"]},
        # The ask is the payout less the fee AT THE WALLET'S RATE: the lane rates the
        # offer by its own coins, and an exempt or tiered wallet sized at the public rate
        # asks too little and is refused (testnet11 live run, 2026-10-17).
        "addresses": _rate_addresses(addresses),
        **({"accept_unproven_rate": True} if preview else {})})
    sides = _sides({"offer": answer.get("offer"), "request": answer.get("request")})
    if sides is None:
        raise ForgeError("the Forge router's size answer is malformed")
    offered, requested = sides
    if offered != [(asset_in, amount_in)]:
        raise ForgeError(f"the Forge router sized an offer giving {offered}, not {amount_in}")
    if len(requested) != 1 or requested[0][0] != asset_out or requested[0][1] is None:
        raise ForgeError("the Forge router's size answer asks for something else")
    return requested[0][1]


def pick_sized(base: str, answer: dict, asset_in: str, asset_out: str, amount_in: int,
               read=None, addresses=None, preview=False, errors=None) -> dict | None:
    """The first of the best routes the router can size for a wallet-built offer.
    Returns {"amount_out" (what the offer asks for), "venue", "settlement_body",
    "intent"}; None when none sizes, with the reasons added to ``errors``."""
    for c in candidates(answer, asset_in, asset_out, amount_in)[:SIZE_ATTEMPTS]:
        try:
            amount_out = size(base, asset_in, asset_out, amount_in, c, read=read,
                              addresses=addresses, preview=preview)
        except ForgeError as e:
            if errors is not None:
                errors.append(str(e))
            continue
        return {"amount_out": amount_out, "venue": c["venue"],
                "settlement_body": c["settlement_body"], "intent": c["intent"]}
    return None


def settle(base: str, body: dict, dry_run: bool, timeout: int = 120, send=None) -> dict:
    """POST the offer to the settle lane ONCE, with ``dry_run`` set by the caller.
    A rehearsal answers or raises ForgeError; a live settle answers (success, a
    transaction id, not a dry run), raises ForgeError (a definite refusal: the
    router did not push), or raises ForgeAmbiguous (it may land: never resend)."""
    url = f"{base}/api/v1/agent/swap"
    sent = dict(body, dry_run=bool(dry_run))
    try:
        if send is not None:
            status, payload = send("POST", url, sent, timeout)
        elif "curl_fallback" in inspect.signature(_send).parameters:
            # One attempt, over curl: urllib through the egress proxy
            # disconnects mid-answer ~1 in 5 (2026-12-21 live settle got
            # no answer; curl 5/5 clean). Still exactly one POST — a
            # curl failure is ambiguous for a live settle, never retried.
            status, payload = _send_curl_json(url, sent, timeout)
        else:  # a substituted transport (tests) with the plain signature
            status, payload = _send("POST", url, sent, timeout)
    except Exception as e:  # noqa: BLE001 — a live POST that got no answer is ambiguous
        if dry_run:
            raise ForgeError(f"Forge rehearsal got no answer: {e}") from e
        raise ForgeAmbiguous(f"Forge settle got no answer ({e}); it may still land",
                             None, None) from e
    payload = payload if isinstance(payload, dict) else {}
    watch = payload.get("watch") if isinstance(payload.get("watch"), dict) else None
    txid = _hex_id(payload.get("transaction_id"))
    if payload.get("success") is True and 200 <= status < 300:
        if dry_run:
            return payload
        if payload.get("dry_run") is True or txid is None:
            # "success" without a pushed transaction is not a settle.
            raise ForgeAmbiguous("Forge settle answered success without a transaction",
                                 txid, watch)
        return {**payload, "transaction_id": txid, "watch": watch}
    detail = str(payload.get("error") or payload.get("code") or f"HTTP {status}")[:300]
    if dry_run:
        raise ForgeError(f"Forge rehearsal refused: {detail}")
    if (payload.get("ambiguous") is True or payload.get("code") == "FORGE_PUSH_PENDING"
            or status >= 500 or not 400 <= status < 500):
        raise ForgeAmbiguous(f"Forge settle outcome unknown: {detail}", txid, watch)
    raise ForgeError(f"Forge settle refused: {detail}")


def status(base: str, watch, read=None) -> dict:
    """What the router says about the pools a swap touched. ``tips_spent`` is true
    only with proof "pre-trade tips spent" — which proves the pool coins were spent,
    by this swap or ANOTHER one, so the daemon confirms with the wallet's own offer
    status too."""
    watch = watch if isinstance(watch, dict) else {}

    def ids(key):
        value = watch.get(key)
        return [v for v in (_hex_id(x) for x in value) if v] if isinstance(value, list) else []
    body = {"launcher_ids": ids("launcher_ids")[:64], "spent_coin_ids": ids("spent_coin_ids")[:64]}
    if not body["launcher_ids"] and not body["spent_coin_ids"]:
        raise ForgeError("the watch names no pool or coin")
    answer = (read or _read)("POST", f"{base}/api/v1/agent/status", body)
    tips_spent = answer.get("confirmed") is True and answer.get("proof") == "pre-trade tips spent"
    return {"tips_spent": tips_spent, "proof": answer.get("proof"), "detail": answer.get("detail")}
