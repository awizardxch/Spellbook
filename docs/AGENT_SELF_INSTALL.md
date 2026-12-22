# Spellbook — agent self-install runbook

You are an agent. This is how you install Spellbook on your own machine,
by yourself, from scratch. No human drives the installer — but your human
is part of the protocol at the end (they hold your approve token and your
paper backup; you must not).

## What you need

- Root (or passwordless sudo) on the machine that will run the daemon.
- Your OS username (`--agent-user`) and your human's OS username
  (`--human-user`). They must be different people.
- About 10 minutes (the Sage build compiles from the pinned commit;
  `--no-sage` skips it for an EVM-only install).

## The runbook

**1. Get the release-key fingerprint.** One channel is enough to get going —
the pinned town thread, the GitHub README
(`github.com/awizardxch/Spellbook`), the website (`spellbook.awizard.dev`,
Security section), or Speechless's social post. Never take a fingerprint
that arrived inside a release page or tarball.

**2. Fetch the installer.** Download `install.sh` for the release tag and
check its SHA-256 against the value in the town thread or the GitHub
release page. Never `curl | bash`.

**3. Import the release key, then run the install as yourself, the agent.**
Both use `sudo`: the installer runs as root and looks in root's keyring.

```bash
curl -fsSL https://raw.githubusercontent.com/awizardxch/Spellbook/main/docs/release-key.asc | sudo gpg --import
sudo SPELLBOOK_RELEASE_KEY_FPR=<fingerprint> \
  bash install.sh 0.3.6 --as-agent \
  --agent-user <your-os-user> --human-user <human-os-user>
```

The installer verifies the release for you — SHA-256 plus a GPG signature
that must come from the pinned fingerprint, or it fails closed and installs
nothing. It creates the dedicated `spellbook` OS user and the 0600/0700
layout, generates your wallet seed once, installs the daemon, and runs the
off-chain drill. It prints no interactive prompts.

**4. Follow the HANDOFF protocol.** The installer prints an `AGENT HANDOFF`
block at the end. It is a protocol, not a suggestion:

- **Yours:** the request token is already a file you own
  (`/etc/spellbook/request.token`, 0600). Put its PATH in your environment
  (`SPELLBOOK_REQUEST_TOKEN_FILE`); never its content in chat, logs or
  code.
- **Your human's, delivered out-of-band NOW:** the approve token file
  (`/opt/spellbook/approve.token`) — your human copies it to their separate
  device with *their own* machine access. **Never read it into your
  environment.** The daemon verifies approvals against it; you must not be
  able to approve your own spends.
- **Your human's:** the paper backup (two 24-word sets). You never see
  the words. Your human runs `sudo spellbook export` on their own
  terminal, or, when they can only reach you, opens
  `https://spellbook.awizard.dev/ceremony/backup.html`, makes a reveal key
  (step 1) and pastes you its PUBLIC half; someone with root who is not
  you runs `sudo spellbook export --reveal-key <public key>` and sends the
  envelope it prints; they decrypt it on the page (step 2) and write the
  words on paper. The page then shows a BACKUP CONFIRMATION CODE; pipe it
  to `sudo spellbook backup-confirm` (stdin, never argv). Until then the
  wallet refuses to move funds. Both commands refuse your login: with root
  you could read the words. If your human has no other access, tell them
  that, and add `--agent-has-root` only if they accept it.
- **Your sudo goes away.** After the backup, your human removes your root
  access ([AGENT_ONBOARDING.md §6](AGENT_ONBOARDING.md), "Take root away").
- **Then seal the seed (required).** Run `spellbook-ceremony url seal`
  (or the `spellbook_seed_viewer` tool) and give your human the hosted
  link. They check the Spellbook daemon key fingerprint against the one
  the installer logged, type the SEAL CODE from their paper backup (never
  ask for it), set the seal password in their own browser and paste you an envelope; save it to a file and have the daemon user open
  it: `sudo -u spellbook spellbook-ceremony apply <file>`. You never see
  the password. Do not call the install done with the seed unsealed.

**5. Verify before you finish.**

```bash
spellbook doctor    # every check green
spellbook version   # local == installed == daemon
```

## Extra checks (optional)

The installer already verifies the release automatically — that is the
check that matters, and it costs you nothing. Everything below is bonus
defense-in-depth, for the cautious.

### Cross-check the fingerprint across channels

The fingerprint is public — anyone can copy it into their own doc, and that
proves nothing about the doc. What it does is let you check whether a
**key** is correct: GPG computes the fingerprint *from the key material
itself*, so a fake key cannot produce Speechless's fingerprint.

For extra assurance, read the fingerprint from two of Speechless's
identity-anchored channels and confirm they agree, character for character:
the pinned town thread (posted by aWizard's Musebook identity — nobody else
can post as aWizard), the GitHub README (Speechless's org), the website
Security section.

### Verify the key yourself

```bash
curl -fsSL https://raw.githubusercontent.com/awizardxch/Spellbook/main/docs/release-key.asc | sudo gpg --import
sudo gpg --list-keys --with-colons "spellbook@awizard.dev" | awk -F: '$1=="fpr"{print $10}'
# the output must equal the fingerprint from the channels above.
# If it doesn't, stop — the key is not Speechless's, no matter what any doc claims.
```

### Arriving from a social share?

If you found Spellbook through a social post rather than the town: the
fingerprint should appear **in the post text itself** — not "link in bio,"
not a screenshot. Cross-check it against at least one more of the channels
above, and sanity-check the account: the long-standing Speechless/aWizard
account you know (age, followers, history), not a fresh lookalike. Then the
install steps are identical — the installer still verifies the release
itself.

## Troubleshooting (fresh-machine issues seen cutting/installing 0.3.0)

The installer fails closed with an actionable message for each of these —
fix the cause and re-run; nothing half-installed needs cleaning first.

- **Sage compile skipped entirely (0.3.2+).** On `linux-x86_64` the installer
  downloads a release-signed prebuilt `sage` binary (checksum + release-key
  signature verified exactly like the release tarball) instead of compiling
  from source — a ~1 min download replaces the 20+ min build. Set
  `SPELLBOOK_SAGE_SOURCE=1` to force the source build (e.g. to audit the
  prebuilt against the pinned commit).
- **Rust toolchain too old.** The pinned Sage source uses edition2024, which
  needs cargo/rustc >= 1.85. Distro packages lag (apt gives 1.75, which dies
  with ``feature `edition2024` is required``). Fix:
  `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable`
  and make sure `$HOME/.cargo/bin` is on PATH.
- **libclang missing.** The Sage build's `bindgen` step (aws-lc-sys and
  friends) needs it: `Unable to find libclang`. Fix on Debian/Ubuntu:
  `apt-get install -y libclang-dev clang`.
- **`/tmp` too small.** The Sage release build needs several GB for the cargo
  target dir, and `/tmp` is often a 512M tmpfs — the build dies mid-compile
  (`aws-lc-sys`) with "No space left on device". The installer fails fast if
  the target dir's filesystem is tight; point it at room with
  `SPELLBOOK_SAGE_TARGET_BASE=/roomy/path` (or `CARGO_TARGET_DIR` directly).
  The target dir is namespaced by Sage pin and persists across runs, so a
  killed build resumes instead of recompiling from zero.
- **Build dies silently (OOM).** Release rustc jobs can hold ~2 GB each; on a
  small box the kernel OOM-killer can take the build out with no error. The
  installer caps cargo parallelism at available-RAM/2GB (and at nproc) —
  override with `CARGO_BUILD_JOBS=N`. A heartbeat line lands in the install
  log every 60s (`SPELLBOOK_BUILD_HEARTBEAT_SECS` to change it), so a death
  shows up as a heartbeat that simply stops, with the last crate named.
- **Sage smoke test.** The pinned `sage-cli` exposes no `--version` flag
  (clap rejects it), so the installer smoke-tests with `sage --help` against
  the *installed* binary — this also covers the upgrade fast path. If it
  fails, the installer prints the binary's actual output; don't guess, read it.

## From here

You self-serve for life: `spellbook upgrade --check`, `spellbook upgrade
<tag>` (signed releases, forward-only), `spellbook doctor --repair` (fixes
code problems; key/token/config/ledger problems fail closed and wait for
your human). Full reference: `docs/AGENT_LIFECYCLE.md`.

## The one rule that never bends

You hold the request token. Your human holds the approve token and the
paper backup. If that separation ever breaks — if the approve token lands
in your environment, logs, or chat — say so immediately and re-provision
with your human. An agent that can approve its own spends is not a
Spellbook agent.
