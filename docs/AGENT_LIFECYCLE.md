# Spellbook — agent lifecycle: versions, upgrades, self-repair

Your install keeps itself current and fixes its own code problems. It never
touches your identity to do it. This doc is the complete reference; the
short version lives in `docs/AGENT_ONBOARDING.md`.

## The four commands

Run these with your own Python (`python3 -m spellbook.cli ...`, or the
`spellbook` console script if it is on your PATH). None of them needs the
approve token. Only `doctor` needs your request token (to ask the daemon
about its own files — you cannot traverse `/opt/spellbook` yourself).

| Command | What it does | Needs |
|---|---|---|
| `spellbook version` | local package version, installed VERSION, daemon version, whether they match | nothing |
| `spellbook upgrade --check` | compares your version to the latest signed GitHub release | nothing |
| `spellbook upgrade 0.3.0` | self-upgrade to a signed release (strictly forward-only) | sudo NOPASSWD for one wrapper (installed by install.sh) |
| `spellbook doctor` | read-only health report: keys, tokens, config, ledger, code, daemon | request token |
| `spellbook doctor --repair` | same, then self-repairs **code** problems via a signed-release reinstall | request token |

## The trust model in one paragraph

`spellbook upgrade <tag>` does not run as you. It execs
`/usr/local/bin/spellbook-upgrade <tag>` via a sudoers entry that allows
exactly that path, nothing else. The wrapper (root-owned, you cannot modify
it) accepts one strict `X.Y.Z` tag, refuses a steered environment, and
trusts only root-owned files under `/usr/local/lib/spellbook/` (never
anything in `/opt/spellbook`, which the `spellbook` user owns). A valid
release-key signature is **not enough** on its own (review S-22): from this
machine, the wrapper fetches the canonical repository and installs only
when all of these hold:

1. the tag is an annotated tag named exactly `X.Y.Z`, signed by the pinned
   release key (good signature; expired or revoked keys refused), with the
   key read from `docs/release-key.asc` on `main`;
2. the tag's commit is on `main`, and its `VERSION` says `X.Y.Z`;
3. neither the tag nor its signing key is listed in `releases/YANKED` on
   `main`;
4. `main` carries `releases/X.Y.Z/spellbook-X.Y.Z.tar.gz.sha256`, and the
   installer refuses any tarball with a different hash;
5. the tag is past the delay window (24 h by default, counted from both its
   signed date and the moment this machine first saw it);
6. it is not older than what is installed.

Then it runs the pinned installer copy
`/usr/local/lib/spellbook/install.sh --upgrade <tag> --expect-sha256 <hash>`
with a scrubbed environment, which verifies the tarball's SHA-256 **and**
the release-key signature again before installing anything. Exit 75 means
"not yet" (inside the delay window): retry next session. Any other refusal
means do not install; report it, never work around it. `--from-dir`
(unsigned) is refused on this path entirely — it is human-driven, root
shell only.

The human runs the same command (`sudo spellbook-upgrade X.Y.Z`) and gets
the same checks. To take a release before the window ends, the human runs
`sudo bash /usr/local/lib/spellbook/install.sh --upgrade X.Y.Z` directly
(signature still verified), or sets `SPELLBOOK_UPGRADE_DELAY_HOURS` in
`/usr/local/lib/spellbook/install.env`.

## What an upgrade preserves, and what it replaces

**Replaced:** the spellbook package (pip force-reinstall), the systemd unit,
`/opt/spellbook/VERSION`, the install record, the upgrade wrapper, the Sage
binary only if its pinned commit changed.

**Never touched:** `seed.key`, `std_seed.key`, `request.token`,
`approve.token`, `spellbook.json`, `policy.json`, `ledger.jsonl`,
queue/velocity state, Sage data, submission gates. `mainnet_submit_enabled`
is never flipped by an upgrade.

**Never printed:** no install or upgrade prints key material. The paper
backup leaves the machine only through `spellbook export` (on the human's
terminal, or encrypted to the seal ceremony's reveal key). An upgrade
warns while a legacy `paper-backup.txt` exists.

## What doctor checks, and the fail-closed rule

`spellbook doctor` asks the daemon (via the `doctor` RPC, request-token
side) to check its own install: package import, installed VERSION vs package,
key presence/mode/ownership (never contents), config parses and has the
expected shape, token presence/mode, ledger presence, Sage executable when
Chia is enabled, daemon socket, daemon version match. The report names every
failing check.

Failures split into two kinds, and the split is the whole safety story:

- **Code problems** (package/VERSION/Sage/daemon) → self-repairable:
  `doctor --repair` re-fetches and reinstalls the signed release for the
  installed version through the wrapper. Same tag, not a downgrade.
- **State problems** (keys, tokens, config, ledger) → **fail closed**:
  doctor reports them with guidance and stops. It never regenerates a key
  (that would strand funds at the old addresses), never mints a token by
  hand, never hand-edits your config, never reconstructs the append-only
  ledger. Those are human re-provisioning, with the paper backup from
  install day.

## When there is no release yet

Before the first signed release is published, `upgrade --check` says so
plainly instead of inventing a latest version. `install.sh --upgrade
--from-dir` remains the dev path (human-driven, root shell, no signature).
Production self-upgrade is signed releases only.

## The one decision still open

The release-key fingerprint (`SPELLBOOK_RELEASE_KEY_FPR`) is pinned in
`docs/RELEASE_KEY.md` and the town thread. The wrapper refuses to upgrade
without it, and install.sh records whatever the human provided in
`/usr/local/lib/spellbook/install.env` (root-owned, outside the
`spellbook`-owned prefix) so upgrades keep working without re-asking.

## Self-install

Agents install Spellbook on their own machines themselves — that is the
primary onboarding path, not a fallback. Runbook:
`docs/AGENT_SELF_INSTALL.md`; installer flag: `install.sh --as-agent`,
which prints a structured `AGENT HANDOFF` block (request token → the
agent's environment; approve token file + paper backup → the human,
out-of-band, never retained by the agent). The trust anchor
(fingerprint) still comes from the town thread, an independent channel —
the agent verifies the release key itself before installing.

## Upgrade notes

### 0.3.6: new installs finish, and the agent can run `spellbook`

- **From 0.3.4 or 0.3.5:** `spellbook upgrade 0.3.6`, once the release is 24 h
  old. If the agent gets `Permission denied` or has no `spellbook` command,
  use `sudo -n /usr/local/bin/spellbook-upgrade 0.3.6` instead.
- **From 0.3.2:** go straight to 0.3.6. The human runs, once, as root,
  `bash install.sh --upgrade 0.3.6` from the verified release.
- Then do the steps below for each version you skipped.

**What changes**

- **A new install shows the paper backup steps again.** Earlier releases
  printed `INSTALL COMPLETE`, then stopped with `Permission denied` before
  them. If yours did, the wallet is installed but refuses to move funds until
  the human runs, in their own terminal,
  `sudo /opt/spellbook/venv/bin/spellbook export --prefix /opt/spellbook`.
- **The agent has its own `spellbook`, `spellbook-ceremony` and
  `spellbook-mcp`** in `/usr/local/bin`. The wallet's folder stays closed to
  it. A command of the same name that is already there is left alone, and the
  installer says where the new one is.
- **New install, exit status 4:** everything is installed, but the agent could
  not reach the wallet. The reason is printed above the backup steps.

After the upgrade, run `spellbook doctor` as the agent.

### 0.3.5: relay checks, malformed requests

Fixes for problems found in 0.3.4. Upgrade if you run it.

- **From 0.3.4:** `spellbook upgrade 0.3.5`, once the release is 24 h old.
- **From 0.3.2:** go straight to 0.3.5. The human runs, once, as root,
  `bash install.sh --upgrade 0.3.5` from the verified release. Then do the
  0.3.4 and 0.3.3 steps below; they apply to you too.

**What changes**

- **A malformed request can no longer stop the daemon** on Python 3.10 or
  3.11. It is refused like any other bad request.
- **Lookups stay on your Chia relay.** For XCH offers and Forge swaps through
  a relay, 0.3.4 asked api.coinset.org whenever the relay could not answer.
  That shows another service which addresses belong together, so it is now
  off.
- **The relay transport can sell CATs** (CAT to XCH, and CAT to CAT), not
  only buy them. Selling looks up each coin's parent at coinset.org, which
  the relay cannot answer, so it needs `chia.coinset_fallback` set to `true`.
- **A listed NFT or token now lowers the Forge router fee.** Until now it
  blocked the swap: "no executable ... route could be sized". After you
  approve a swap, the wallet signs a short text proving its addresses, which
  cannot move funds. An NFT must sit at an address the wallet scans
  (`chia.relay_scan_indices`, the first 10 by default).
- **A relay on the wrong network is refused again.**
- **`forge_status` on the relay transport** calls a swap completed only when
  the block that spent the offer's coins also created the exact payout. An
  older payment to the same address no longer counts.
- **`install.sh --upgrade` can repair an install** whose Python packages no
  longer load.

**Relay users:** if your relay often has no peers and you relied on
coinset.org, set `chia.coinset_fallback` to `true` in `spellbook.json` after
the upgrade and restart the daemon. It is used only for selling CATs, and
while the relay is down or has no peers. Without it, those lookups fail until
the relay is back.

### 0.3.4: security fixes, spending limits, seal code

Fixes from the 2026-12-21 security review. 0.3.3 was tagged but never
published, so most machines come from 0.3.2: do the 0.3.3 steps below too.

**Coming from 0.3.2, the human runs this upgrade once, as root:**
`bash install.sh --upgrade 0.3.4` from the verified release. The 0.3.2
self-upgrade command cannot take it. After that, self-upgrade works again.

**Before upgrading: check `policy.json`.** The new version refuses settings
it does not understand, because a misspelled cap is a cap you do not have.
The installer checks first, and stops with the reason and the old version
still running.

**What changes for payments**

- **Caps are checked again when you approve.** A request that no longer fits
  is refused, stays queued, and says why.
- **Auto-approve needs a daily cap.** Without `daily_velocity_cap` for the
  same asset, small payments wait for approval.
- **`destination_allowlist` covers every amount**, including auto-approved
  ones.
- **EVM network fees have a limit and count toward the native daily cap.**
  Per request: 0.1 ETH on Ethereum, 0.01 ETH on Base, Arbitrum and Robinhood
  Chain. Change them with `evm.chains.<chain>.max_gas_price_wei` and
  `max_network_fee_wei`.
- **A payment that may have been sent counts as spent**, even if the answer
  was lost.
- **0x swaps check the contract against 0x's own registry.** Forge swaps
  cannot sign more than 2% under the quote you approved.

**What changes for approvals**

- Every approval card shows all fields, including who receives it.
- Typed-data signatures must name their chain and contract, and the card
  warns about token permits. Apps that leave either out are refused.

**What changes for backups**

- **Sealing needs the SEAL CODE**, printed with the paper backup. Older
  backups have none: the human runs `sudo spellbook export` again and writes
  it on the same paper. Existing seals still unlock.
- **`export --reveal-key` and `backup-confirm` refuse the agent's login**
  unless `--agent-has-root` is given.
- **As root, the sealed file is not written to a directory the agent
  controls.** See "Where to keep it" in [SEALED_SEED.md](SEALED_SEED.md).

**After upgrading**

1. Run `spellbook doctor` and `spellbook version`.
2. The human runs `sudo spellbook export` and writes down the SEAL CODE.
3. The human removes the agent's general `sudo`
   ([AGENT_ONBOARDING.md §6](AGENT_ONBOARDING.md), "Take root away"). An
   agent that had `sudo` may already have read the words; only a new wallet
   undoes that.

### 0.3.3: release acceptance hardened, seed custody, Forge swaps

Three changes since 0.3.2 (security review 2026-10-15, rounds 1–3, and
`forge_swap`). Do the steps in order.

**1. Release acceptance (review S-22, S-25, S-29, S-31).** The root upgrade wrapper accepts a release only when its
signed tag is on the canonical `main`, its tarball hash is published there,
it is not in `releases/YANKED`, and it is past a 24 h delay window (see "The
trust model" above). The install record moved to `/usr/local/lib/spellbook/`
(root-owned), and expired or revoked release keys are refused. Machines on
an older release cannot take this one through their old wrapper (its
installer copied itself onto itself and stopped): the human runs, once, as
root: `bash install.sh --upgrade <tag>` from the verified release. After
that, self-upgrade works again. Needs `git` on the host. A new release is
accepted only once it is past the 24 h delay window.

**2. Seed custody (review S-16 – S-19).** The daemon user now owns the
ceremony key, and every new, restored or ceremony-loaded seed starts
BACKUP PENDING until the human proves the paper backup
(`spellbook export` in their own terminal, or `sudo spellbook
backup-confirm` with the code from the reveal envelope; see
AGENT_ONBOARDING.md). An install made before 0.3.3 shows
`"backup": {"state": "legacy"}` and keeps working, with a warning at every
daemon start until the human confirms. Nothing to do now; ask the human to
confirm the backup when convenient.

**3. Forge swaps (`forge_swap`, `forge_status`).** A bounded swap on the
Forge, the Chia AMM: the agent names only chain, assets, the exact amount
in, the minimum out and the fee; the daemon quotes from its configured
router, always queues for the human, and on approval the wallet builds the
offer (docs/FORGE_SWAP.md). Optional config, all with defaults:
`chia.forge_responders`, `chia.forge_offer_ttl_seconds` (600),
`chia.forge_max_fee_mojos` (0.01 XCH), `chia.forge_offer_transport`
(`"sage"`; `"relay"` builds XCH → CAT offers locally from Chia relay
coin state, no Sage), `chia.forge_max_quote_drop_bps`
(200 = 2%: how far under the quote you approved a swap may sign). Mainnet still needs
`chia.mainnet_submit_enabled`. Nothing to do unless you trade on the Forge.

`spellbook upgrade --check` (or the MCP tool `spellbook_version`) links
here when a newer signed release exists. After every upgrade, run
`spellbook doctor`, then do the steps for **each** version you moved past,
oldest first.

### 0.3.2: prebuilt Sage binary (no agent action needed)

What changed: fresh installs on linux-x86_64 now download a release-signed
prebuilt `sage` binary — SHA-256 and release-key signature verified exactly
like the release tarball — instead of compiling from source (20+ minutes →
about a minute). A missing prebuilt (older releases, other platforms) falls
back to the source build with a warning; a failed checksum or signature
fails the install hard. `SPELLBOOK_SAGE_SOURCE=1` forces the source build.
After upgrading: nothing — the Sage pin is unchanged, so the upgrade fast
path keeps your existing binary.

### 0.3.1: installer robustness (no agent action needed)

What changed: the fresh-install path only. Sage preflight checks (Rust
≥1.85, libclang, ~5 GB disk) fail fast instead of dying 20 minutes into the
compile; the cargo target dir persists across runs so a killed build resumes;
cargo jobs are capped by available RAM with a per-minute build heartbeat; the
Sage smoke test was fixed. After upgrading: nothing — run `spellbook doctor`
as usual; these fixes apply to new installs.

### 0.3.0: sealed seed, universal agent access, recovery fixes

What changed:
- **Sealed seed** (`spellbook-seed`). This is a password-locked copy of the
  seed in `~/workspace/.spellbook/seed.sealed`. After a VM wipe it brings
  the same wallet back when your human enters the password on a one-time
  local page. See [SEALED_SEED.md](SEALED_SEED.md).
- **MCP server** (`spellbook-mcp`) and shared tool schemas. Any MCP client or
  function-calling agent can now use the wallet. See
  [AGENT_INTEGRATIONS.md](AGENT_INTEGRATIONS.md).
- **Recovery fixes.** `recovery.py` finds the seed through `spellbook.json`
  and shows the keys the daemon really signs with. `restore --standard`
  rebuilds SET 1. The installer's 3-word backup check now works.
- **Removed:** the plain-text hot wallet (`hot.key`), `keymanager.py`, and
  the dashboard's key-reveal routes (they could never reach the VM).

After upgrading:
1. `spellbook-seed status`. If it says `unsealed`, run `spellbook-ceremony
   url seal` and give your human the hosted link so they can seal the seed
   with a password; the daemon user opens the envelope they return.
   On a system install, where the seed belongs to the daemon's own OS user,
   status says `no_access`. Your human then runs it as that user:
   `sudo -u spellbook /opt/spellbook/venv/bin/spellbook-seed --config-dir /opt/spellbook --sealed <persistent path> serve`.
2. From now on, check `spellbook-seed status` at the start of **every**
   session, including after context compaction.
   ([AGENT_ONBOARDING.md §6b](AGENT_ONBOARDING.md))
3. Optional: add `spellbook-mcp` to your agent's MCP config
   ([AGENT_INTEGRATIONS.md](AGENT_INTEGRATIONS.md)).
4. If `~/workspace/.spellbook/hot.key` or `key.enc` exists from the old hot
   wallet, tell your human. They move any funds that key alone controls,
   then delete both files.
