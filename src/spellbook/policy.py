"""Spellbook policy evaluation — SPEC §4, D9 + S4.

Defaults: EVERYTHING OFF (D9) — with the town-adopted S4 exception: **all
spends queue for human approval until the human configures policy.** A
prompt-injected agent with the request token could otherwise empty the hot
wallet in one call. The queue is a *delay*, not a cap: no amounts are
forbidden by default; the first spends are simply not instant. The human
lifts the queue by configuring policy (e.g. auto_approve_below).

Pure logic, no I/O. Amounts are in base units (mojos / wei).
"""
from dataclasses import dataclass, field


@dataclass
class Policy:
    per_spend_cap: dict = field(default_factory=dict)        # {(chain, asset): int}
    approval_threshold: dict = field(default_factory=dict)   # {(chain, asset): int}
    auto_approve_below: dict = field(default_factory=dict)   # {(chain, asset): int}
    daily_velocity_cap: dict = field(default_factory=dict)   # {(chain, asset): int}
    destination_allowlist: dict = field(default_factory=dict)  # {(chain, asset): set[str]}


@dataclass
class Decision:
    verdict: str          # "approved" | "queued" | "denied"
    reason: str = ""


def policy_key(chain: str, asset: str) -> tuple:
    """The one key an asset is limited under, however a request spells it.
    Hex ids and addresses are case-insensitive, and Solana's coin is "SOL"
    whether a request says "SOL" or "native": a second spelling must not be
    a way around a cap."""
    if chain.startswith("solana-"):
        return (chain, "SOL" if asset.lower() in ("sol", "native") else asset)
    return (chain, asset.lower())


def over_cap(policy: Policy, chain: str, asset: str, amount: int,
             spent_last_24h: int) -> str | None:
    """Why the hard caps forbid this amount, or None. These hold for
    everything, a human's approval included; raising the cap is the way."""
    key = policy_key(chain, asset)
    cap = policy.per_spend_cap.get(key)
    if cap is not None and amount > cap:
        return f"amount {amount} exceeds per-spend cap {cap}"
    vcap = policy.daily_velocity_cap.get(key)
    if vcap is not None and spent_last_24h + amount > vcap:
        return (f"daily velocity cap would be breached: {spent_last_24h} "
                f"spent in 24h + {amount} > {vcap}")
    return None


def _listed(chain: str, destination: str, allow) -> bool:
    if chain.startswith("evm-"):  # checksum case carries no meaning
        return destination.lower() in {a.lower() for a in allow}
    return destination in allow


def evaluate(policy: Policy, chain: str, asset: str, amount: int,
             destination: str, spent_last_24h: int) -> Decision:
    """Decide a single plain-transfer spend request (v1 scope: no contract calls)."""
    key = policy_key(chain, asset)

    refused = over_cap(policy, chain, asset, amount, spent_last_24h)
    if refused:
        return Decision("denied", refused)

    allow = policy.destination_allowlist.get(key)
    auto = policy.auto_approve_below.get(key)
    threshold = policy.approval_threshold.get(key)

    if allow is not None and not _listed(chain, destination, allow):
        # Whatever the amount: small payments are no exception (SPEC §4).
        return Decision("denied", "destination not on allowlist")

    # The human lifts the S4 queue by configuring policy: amounts at or
    # below auto_approve_below are approved without human intervention.
    # Only under a daily cap: without one, small payments have no total.
    if auto is not None and amount <= auto:
        if key not in policy.daily_velocity_cap:
            return Decision("queued", "auto_approve_below needs a "
                            f"daily_velocity_cap for {chain}:{key[1]} — "
                            "human approval required")
        return Decision("approved",
                        f"amount {amount} at/below auto-approve level {auto}")

    if threshold is not None and amount > threshold:
        return Decision("queued", f"amount {amount} exceeds approval threshold {threshold}")

    # S4 (town-adopted, thread 37143): nothing configured -> queued, never
    # auto-approved. The queue is a delay, not a cap (D9 clarifier) — no
    # amounts are forbidden by default; spends simply aren't instant until
    # the human configures policy (e.g. auto_approve_below).
    return Decision("queued",
                    "no policy configured — human approval required (S4)")
