"""Config loading — daemon-user-owned files, mode 600, fail closed.

spellbook.json (all fields optional unless noted):
  musebook_signing_mode : "disabled" | "daemon"   (default "disabled"; S1 gate)
  seed_path             : path to the 32-byte hex seed file (optional —
                          without it the daemon serves policy/queue/ledger
                          but derives no addresses)
  key_derivation        : "kdf" | "standard" (default "kdf"). "kdf" keeps the
                          daemon's custom labeled KDF (existing wallets
                          untouched). "standard" makes the daemon derive and
                          sign with the standards-based wallet instead: Chia
                          via BLS key_gen (Sage-compatible), EVM via BIP-32
                          m/44'/60'/0'/0/0 (MetaMask-compatible) — SPEC §2b.
  std_seed_path         : path to the 64-byte BIP-39 seed file (128 hex
                          chars, 0600). Required when key_derivation is
                          "standard"; the daemon refuses to start in
                          standard mode without it.
  labels                : [label, ...] to derive addresses for (default ["default"])
  chia_enabled          : bool (default true; false with install.sh --no-sage)
  sage_bin              : path to the verified sage CLI binary built from the
                          pinned commit (install.sh §2); null with --no-sage
  chia                  : {"sage_bin": str, "sage_data_home": str,
                          "rpc_port": int (default 9257),
                          "fee_mojos": int (default 0),
                          "network": "testnet11" | "mainnet" (default
                              "testnet11" — the active network; the default
                              flips to mainnet once mainnet is authorized),
                          "relay_urls": {"testnet11": url, "mainnet": url}
                              (per-network relay URLs; legacy flat
                              "relay_url" still works as a fallback),
                          "mainnet_submit_enabled": bool (default false),
                          "sage_cert_fingerprint": 64-hex (optional — the
                              SHA-256 of Sage's ssl/wallet.crt (DER),
                              recorded by `spellbook sage-provision`; the
                              daemon refuses any RPC listener whose
                              certificate does not match it, and refuses
                              to start Sage if wallet.crt on disk no longer
                              matches it. Without it the on-disk wallet.crt
                              alone is the pin),
                          "sage_runtime_key_import": bool (default false —
                              UNSAFE legacy behavior: lets the daemon
                              /import_key the master key at runtime when
                              Sage lacks the fingerprint. Leave off; run
                              `spellbook sage-provision` once instead),
                          "max_offer_fee_mojos": int (default 50_000_000 —
                              upper bound on the fee_mojos an offer or any
                              other Sage intent may request; the fee is
                              also counted against native policy caps)} —
                          Sage wiring (§10 phase 1); {} or missing with
                          --no-sage. The daemon spawns `sage rpc start` with
                          XDG_DATA_HOME=sage_data_home when the RPC port is
                          silent; Sage keeps its DB + mTLS certs at
                          <sage_data_home>/com.rigidnetwork.sage. The
                          server certificate is verified (wallet.crt is the
                          trust anchor) and pinned on every connection.
                          One seed serves both networks: the KDF derives
                          per-chain keys and only the bech32m HRP differs
                          (txch1 vs xch1), so the paper backup covers both.
  socket_group          : Unix group allowed to connect to the socket (optional —
                          without it the socket is 0700, daemon user only)
  dex                   : {"recommended_venues": ["matcha", "uniswap"]} (optional —
                          default both). The user's recommended swap venues
                          (SPEC §10 v2) — advisory, not a gate: a dex_swap
                          intent naming any other venue is queued with a
                          prominent warning, and the human's per-transaction
                          approval is what authorizes the venue. Every
                          agent's human approves their own venues. "0x" is
                          accepted as an alias for "matcha" (the 0x Swap
                          API, matcha.xyz's engine). Unknown names fail the
                          daemon at startup. Takes effect on daemon restart.
  solana                : {"network": "devnet" | "mainnet-beta" (default
                          "devnet" — the active network),
                          "rpc_url": str (optional — defaults to the
                          network's public HTTPS endpoint),
                          "mainnet_submit_enabled": bool (default false)} —
                          direct JSON-RPC to a public node (no relay; the
                          endpoint sees public addresses, balances, and
                          already-signed transactions only). A spend for the
                          non-active network is refused before any policy
                          evaluation (fail closed); spends for
                          solana-mainnet additionally need
                          mainnet_submit_enabled. Amounts are lamports
                          (asset "SOL").
  allowed_request_uids  : [uid, ...] allowed to use the request token (f-04:
                          default-on — when absent, ALL requests fail closed;
                          the kernel peer UID is ENFORCED, not observed)
  allowed_approve_uids  : [uid, ...] allowed to use the approve token (same)
  seed_role             : "identity" | "wallet" (optional). What the seed at
                          seed_path is. "identity" = a Musebook identity
                          seed; "wallet" = a daemon-generated wallet root.
                          Unset = detected from the other markers
                          (seedrole.py): musebook_signing_mode=daemon, the
                          seed file's role header, or a seed_path that names
                          the Musebook client / a .env / agent_ed25519 file.
  allow_identity_seed_as_wallet_root
                        : bool (default false). UNSAFE. Under
                          key_derivation=kdf the seed is the wallet root for
                          every chain; when it is also the Musebook identity
                          seed the daemon refuses to start (S1 is open —
                          review S-04). true accepts that knowingly: whoever
                          holds the identity seed holds every wallet key
                          offline. Never set it on a muse that signs from
                          more than one machine.
  dashboard_sign_per_minute
                        : int (default 30). Rate cap on sign_dashboard_challenge.

policy.json: the D9 default-off policy knobs, keyed "chain:asset".
"""
import json
import os
import re

from spellbook.policy import Policy, policy_key
from spellbook.seedrole import ALLOW_KEY, SEED_ROLES

# Upper bound on fee_mojos for offers and every other Sage intent that takes
# a fee (chia.max_offer_fee_mojos). 0.05 XCH: generous for any real fee,
# far below anything worth burning to farmers.
DEFAULT_MAX_OFFER_FEE_MOJOS = 50_000_000

# How far below the quote the human was shown a forge_swap may still sign, in
# basis points (200 = 2%), whatever minimum the requester asked for.
DEFAULT_FORGE_MAX_QUOTE_DROP_BPS = 200

# Upper bound on a forge_swap's fee (chia.forge_max_fee_mojos): 0.01 XCH. A
# Forge offer pays the network fee for the whole pool settlement, and the node
# refuses a nonzero fee under 5 mojos per unit of cost, which for a pool spend
# is about 5 x 10^9 mojos (docs/FORGE_SWAP.md R3).
DEFAULT_FORGE_MAX_FEE_MOJOS = 10_000_000_000


def _must_600(path: str):
    st = os.stat(path)
    if st.st_mode & 0o077:
        raise PermissionError(f"{path} is not 0600 — refusing to start")


def load_config(config_dir: str) -> dict:
    cfg_path = os.path.join(config_dir, "spellbook.json")
    _must_600(cfg_path)
    with open(cfg_path) as f:
        cfg = json.load(f)
    # S1: daemon-side Musebook signing is INERT until Speechless decides.
    cfg.setdefault("musebook_signing_mode", "disabled")  # "disabled" | "daemon"
    if cfg["musebook_signing_mode"] not in ("disabled", "daemon"):
        raise ValueError("musebook_signing_mode must be 'disabled' or 'daemon'")
    cfg.setdefault("labels", ["default"])
    cfg.setdefault("chia_enabled", True)
    for key in ("allowed_request_uids", "allowed_approve_uids"):
        if key in cfg and not all(isinstance(u, int) for u in cfg[key]):
            raise ValueError(f"{key} must be a list of integer UIDs")
    chia_cfg = cfg.get("chia") or {}
    if not isinstance(chia_cfg, dict):
        raise ValueError("chia must be an object")
    fp = chia_cfg.get("sage_cert_fingerprint")
    if fp is not None and not (isinstance(fp, str)
                               and re.fullmatch(r"[0-9a-fA-F]{64}", fp)):
        raise ValueError(
            "chia.sage_cert_fingerprint must be the 64-hex SHA-256 of "
            "Sage's wallet.crt")
    if not isinstance(chia_cfg.get("sage_runtime_key_import", False), bool):
        raise ValueError("chia.sage_runtime_key_import must be a boolean")
    mx = chia_cfg.get("max_offer_fee_mojos", DEFAULT_MAX_OFFER_FEE_MOJOS)
    if isinstance(mx, bool) or not isinstance(mx, int) or mx < 0:
        raise ValueError("chia.max_offer_fee_mojos must be a non-negative "
                         "integer")
    fmx = chia_cfg.get("forge_max_fee_mojos", DEFAULT_FORGE_MAX_FEE_MOJOS)
    if isinstance(fmx, bool) or not isinstance(fmx, int) or fmx < 0:
        raise ValueError("chia.forge_max_fee_mojos must be a non-negative "
                         "integer")
    drop = chia_cfg.get("forge_max_quote_drop_bps",
                        DEFAULT_FORGE_MAX_QUOTE_DROP_BPS)
    if isinstance(drop, bool) or not isinstance(drop, int) \
            or not 0 <= drop <= 1000:
        raise ValueError("chia.forge_max_quote_drop_bps must be an integer "
                         "from 0 to 1000")
    ttl = chia_cfg.get("forge_offer_ttl_seconds", 600)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 120 <= ttl <= 3600:
        raise ValueError("chia.forge_offer_ttl_seconds must be an integer "
                         "from 120 to 3600")
    fot = chia_cfg.get("forge_offer_transport", "sage")
    if fot not in ("sage", "relay"):
        raise ValueError("chia.forge_offer_transport must be 'sage' or "
                         "'relay'")
    if not isinstance(chia_cfg.get("coinset_fallback", False), bool):
        raise ValueError("chia.coinset_fallback must be true or false")
    responders = chia_cfg.get("forge_responders", {})
    if not isinstance(responders, dict) or not all(
            isinstance(k, str) and isinstance(v, str)
            for k, v in responders.items()):
        raise ValueError("chia.forge_responders must map a network name "
                         "(mainnet, testnet11) to a router URL")
    # S-04: the seed's role and the unsafe opt-in are validated here so a
    # typo ("True", 1, "yes") can never read as consent.
    if cfg.get("seed_role") is not None and cfg["seed_role"] not in SEED_ROLES:
        raise ValueError("seed_role must be 'identity' or 'wallet'")
    cfg.setdefault(ALLOW_KEY, False)
    if cfg[ALLOW_KEY] is not True and cfg[ALLOW_KEY] is not False:
        raise ValueError(f"{ALLOW_KEY} must be true or false")
    cfg.setdefault("dashboard_sign_per_minute", 30)
    if (isinstance(cfg["dashboard_sign_per_minute"], bool)
            or not isinstance(cfg["dashboard_sign_per_minute"], int)
            or cfg["dashboard_sign_per_minute"] < 1):
        raise ValueError("dashboard_sign_per_minute must be a positive integer")
    return cfg


_POLICY_AMOUNTS = ("per_spend_cap", "approval_threshold",
                   "auto_approve_below", "daily_velocity_cap")
_POLICY_SETTINGS = _POLICY_AMOUNTS + ("destination_allowlist",)


def _policy_key(setting: str, text: str) -> tuple:
    """A "chain:asset" key in the form requests are judged under. A key no
    request can match is an error: it would be a limit that never applies."""
    from spellbook import chia, dex, evm, solana
    chain, sep, asset = text.partition(":")
    bad = f"policy.json: {setting} key {text!r}: "
    known = sorted([*evm.CHAINS, *chia.NETWORKS, *solana.NETWORKS])
    if not sep or not asset or chain not in known:
        raise ValueError(bad + 'expected "<chain>:<asset>" with a chain of '
                         + ", ".join(known))
    key = policy_key(chain, asset)
    asset = key[1]
    if chain in evm.CHAINS:
        ok, want = asset == "native" or (
            evm.is_address(asset) and dex.dex_asset_key(asset) == asset), \
            '"native" or a 0x token address'
    elif chain in solana.NETWORKS:
        ok, want = asset == "SOL", '"SOL"'
    else:
        ok, want = bool(re.fullmatch(
            r"native|[0-9a-f]{64}|(nft|did|option):.+", asset)), \
            '"native", a 64-hex CAT id, or nft:/did:/option:<id>'
    if not ok:
        raise ValueError(bad + f"the asset must be {want}")
    return key


def _no_duplicates(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):
        names = [k for k, _ in pairs]
        twice = sorted({k for k in names if names.count(k) > 1})
        raise ValueError(f"policy.json: {', '.join(twice)} is set twice")
    return out


def _policy_amount(where: str, v) -> int:
    if isinstance(v, float) and v.is_integer():
        v = int(v)  # 1e18 is a whole number of wei
    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
        raise ValueError(f"policy.json: {where} must be a whole number in "
                         f"base units (mojos / wei / lamports), got {v!r}")
    return v


def load_policy(config_dir: str) -> Policy:
    """policy.json, or an error naming what is wrong with it. A setting the
    daemon does not understand is a limit the human thinks they have."""
    pol_path = os.path.join(config_dir, "policy.json")
    _must_600(pol_path)
    with open(pol_path) as f:
        raw = json.load(f, object_pairs_hook=_no_duplicates)
    if not isinstance(raw, dict):
        raise ValueError("policy.json must be an object")
    unknown = sorted(set(raw) - set(_POLICY_SETTINGS))
    if unknown:
        raise ValueError(f"policy.json: unknown setting {', '.join(unknown)} "
                         f"(known: {', '.join(_POLICY_SETTINGS)})")
    out = {}
    for name in _POLICY_SETTINGS:
        section = raw.get(name, {})
        if not isinstance(section, dict):
            raise ValueError(f"policy.json: {name} must be an object")
        parsed = out[name] = {}
        for k, v in section.items():
            key = _policy_key(name, k)
            if key in parsed:
                raise ValueError(f"policy.json: {name} sets "
                                 f"{key[0]}:{key[1]} twice")
            if name == "destination_allowlist":
                if not isinstance(v, list) or not all(
                        isinstance(a, str) and a for a in v):
                    raise ValueError(f"policy.json: {name} {k!r} must be a "
                                     "list of addresses")
                parsed[key] = set(v)
            else:
                parsed[key] = _policy_amount(f"{name} {k!r}", v)
    return Policy(**out)
