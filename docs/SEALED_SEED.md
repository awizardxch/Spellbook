# Sealed seed: password unlock that survives VM wipes

**Goal:** every new or compacted agent session on the same VM can get the
**same** wallet back. The human only enters a password. Nobody re-types
24 words, and the agent never sees the password or the seed.

Code: `src/spellbook/sealed.py`. CLI: `spellbook-seed`. Tests:
`tests/test_sealed.py`.

## Flow

```
install / first run            VM wipe                       next session
───────────────────            ───────                       ────────────
seed.key (+ std_seed.key)      seed files gone               spellbook-seed status → locked (exit 3)
        │                      seed.sealed survives          spellbook-ceremony url seal → hosted link
spellbook-ceremony url seal    (~/workspace persists)        human: link → password → envelope
human: link → password → envelope                            daemon user: spellbook-ceremony apply
daemon user: spellbook-ceremony apply                        seed files rewritten (0600), same wallet
        │                                                    daemon starts
~/workspace/.spellbook/seed.sealed
```

## Commands

| Command | Who | What |
|---|---|---|
| `spellbook-seed status [--json]` | agent, every session | Shows the public state and needs no password. Exit codes: 0 unlocked, 3 locked, 4 unsealed, 5 mismatch, 6 empty, 7 no_access (a system install owned by the daemon's user: run as that user) |
| `spellbook-ceremony url seal` | agent | Hosted seal/unlock link with the daemon's PUBLIC key in the fragment (see below) |
| `spellbook-ceremony apply FILE` | daemon user or root | Opens the envelope the hosted page printed, then seals or unlocks. Refuses the agent's OS user |
| `spellbook-seed serve [--port 8787]` | the HUMAN, as the daemon user or root | One-time local page. It shows **Seal** when unsealed and **Unlock** when locked, and exits after one success or 5 wrong passwords. Refuses the agent's OS user (S-18) |
| `spellbook-seed seal [--replace]` | human at a terminal | TTY password prompt, entered twice. `--replace` changes the password, but only for the **same** wallet |
| `spellbook-seed unlock` | human at a terminal | TTY password prompt |

Every command also takes `--config-dir DIR` and `--sealed PATH`. The
environment variables `SPELLBOOK_CONFIG_DIR` and `SPELLBOOK_SEALED_PATH`
set the same things. `--password-stdin` exists for a human's own
pipeline. An agent must never use it.

## Seal and unlock through the hosted page (the agent's route)

Review 2026-10-15 S-17/S-18: the agent never starts, serves or reads a page
the human types a password into. The page is hosted,
`https://spellbook.awizard.dev/ceremony/seal.html`, and runs only in the
human's browser (no network, pinned by `ceremony/asset-index.json`):

1. The agent gets the link: `spellbook-ceremony url seal` (or the MCP tool
   `spellbook_seed_viewer`). It carries only the daemon's ceremony PUBLIC
   key, in the URL fragment, read from the root-owned copy the installer
   publishes (`/usr/local/share/spellbook/ceremony.pub.pem`).
2. The human compares the **Spellbook daemon key fingerprint** the page
   shows with the one the daemon printed for them (installer log, their
   own terminal `spellbook export` screen, `sudo spellbook ceremony-key`),
   types the password, and pastes the agent an encrypted envelope. To
   seal, they also type the **SEAL CODE** printed with their paper backup.
3. The agent saves the envelope to a file; the daemon user opens it:
   `sudo -u spellbook /opt/spellbook/venv/bin/spellbook-ceremony apply - < FILE`.
   It refuses the agent's OS user, enforces the password strength rule the
   page shows, and seals or unlocks. The agent cannot open the envelope.

**Why the SEAL CODE.** Anyone can encrypt to a public key, so the agent
could replace the human's envelope with one holding its own password. The
code is derived from the seed, shown only with the paper backup, and
travels inside the envelope; `apply` refuses to seal without it. It opens
nothing and stays the same after a restore. A backup made before this
version has no code: run `sudo spellbook export` once more to see it.
Unlocking needs no code, because only the right password opens the seal.

The relay step needs the daemon user or root. There is deliberately no
daemon route for it: a request-token route that installs an envelope
would let the agent seal its own seed to the public key. On a single-user
agent VM (the daemon runs as the agent's own user) there is no custody
separation for software to enforce: anything running as that user can
read the seed files while they are unlocked (review S-16, S-18).

## Reaching the local viewer page (human-started)

`serve` binds `127.0.0.1` by default. The human reaches it by one of:
- a browser on the VM itself
- an SSH tunnel: `ssh -L 8787:127.0.0.1:8787 <vm>`, then open the link locally
- the platform's port-forward or preview URL, **if it is TLS and private
  to the human**: `spellbook-seed serve --host 0.0.0.0 --allow-remote`

The page is plain HTTP, so it must never be exposed on an open network
without TLS in front. The URL carries a random one-time token, and every
other path returns 404. Responses are `no-store` with a CSP that allows
no scripts. The server logs neither the token nor the password.

## File format (`seed.sealed`, version 1)

```json
{"format": "spellbook-sealed-seed", "version": 1,
 "kdf": {"name": "scrypt", "n": 131072, "r": 8, "p": 1, "salt": "<b64>"},
 "cipher": "aes-256-gcm", "nonce": "<b64>", "created": "…Z",
 "fingerprint": "<16 hex>", "has_std_seed": true,
 "ciphertext": "<b64 ciphertext+tag>"}
```

- The plaintext is `{"seed": <64 hex>, "std_seed": <128 hex>|null}`,
  which is exactly the files the daemon loads.
- The whole header is GCM additional data. Editing any field, or using a
  wrong password, fails closed with nothing written.
- scrypt costs about 128 MiB per guess. The cost is stored in the header
  and bounded when the file is opened.
- `fingerprint` is `sha256("spellbook-sealed-fp/v1" ‖ seed)[:16 hex]`.
  It lets `status` check the disk seed against the seal without the
  password, and reveals nothing usable about a 256-bit seed.
- The file is written 0600 through a temp file and an atomic rename. The
  seed files are written 0600 with `O_EXCL`. When run as root (system
  install), each file goes to the daemon user, and a directory that anyone
  but root and the daemon user can change is refused.

**Where to keep it on a system install.** The directory must survive a wipe
and belong to the daemon user, even inside the agent's workspace. Never
hand the file to the agent: with a password it chose or guessed, the file
is the wallet. Pass the path with `--sealed`:

```bash
sudo install -d -o spellbook -g spellbook -m 700 <persistent dir>
```

The agent can still delete or swap a directory that sits inside its own
workspace, so keep the paper backup, and after an unlock check that the
addresses are the ones on it.

## Safety rules the code enforces

1. **It never overwrites a different wallet.** Unlock refuses if any seed
   file exists with different contents, and it checks every target before
   writing any. Seal with `--replace` refuses if the existing seal holds a
   different wallet than the disk.
2. **It never seals partially.** A `key_derivation=standard` config must
   have `std_seed.key` before sealing.
3. **The daemon names the problem.** If a seed file is missing and a seal
   exists, `spellbookd` fails with "seed is sealed and not unlocked … ask
   the human". The agent must not re-install, because that would mint a
   new wallet.
4. **Secrets stay out of every output.** No seed or password appears in
   stdout, stderr, logs, argv or env.

## What it does and does not protect

- **Protects:** the seed at rest in `~/workspace`, including a leaked,
  synced or backed-up workspace. An attacker must brute-force the
  password against scrypt.
- **Does not protect** against a hostile process running as the same OS
  user while the seed is unlocked. The seed files are readable then, just
  as they were before this change. The system install's separate daemon
  user (install.sh, S2) is what isolates the key from the agent.
- **Losing the password** means the seal is useless. Only the paper
  backup recovers the wallet then, so keep both.

## Wiring it into agent sessions

In the agent's startup instructions (or a session-start hook), add:

```bash
spellbook-seed status || echo "Spellbook seed not unlocked — see docs/SEALED_SEED.md"
```

On `locked`/`unsealed`, the agent gets the hosted seal link
(`spellbook-ceremony url seal`), sends it to its human, relays the
envelope they return to the daemon user (`spellbook-ceremony apply`), and
waits for `spellbook-seed status` to report `unlocked` before it starts
`spellbookd`.
