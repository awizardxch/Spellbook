#!/usr/bin/env bash
#
# Spellbook installer — SPEC_V1.md §14 (S9: verify before you run).
#
# This script is NEVER piped from curl. The documented flow is:
#   curl -fsSL -o install.sh \
#     https://raw.githubusercontent.com/awizardxch/Spellbook/<tag>/install.sh
#   sha256sum -c  # against the hash in the pinned town thread and README
#   bash install.sh <tag> [--no-sage] [--agent-user NAME] [--human-user NAME]
#
# Local-test flow (no published release yet — Speechless tests first):
#   bash install.sh --from-dir /path/to/Spellbook [--no-sage] ...
#   (skips the download + signature steps; everything else is identical)
#
# What it does:
#   1. Verifies the release tarball (checksum + release-key signature) — fail closed.
#   2. Installs the Sage CLI for the pinned commit (SPEC §3/D4, §10 step 1).
#      Prefers a release-signed prebuilt binary (checksum + release-key
#      signature verified exactly like the release tarball, plus a
#      .sage-pin sidecar proving it was built from the pinned commit), so a
#      quick install never needs the ~20-minute source compile. Local
#      prebuilts are tried before the network: $SPELLBOOK_SAGE_PREBUILT, then
#      repo-vendored releases/ under the source tree (this is what makes
#      --from-dir installs quick). Only when no signed, pin-compatible
#      prebuilt exists does it clone the Sage repo, check out the exact
#      pinned commit, assert `git rev-parse HEAD` equals the pin, and compile
#      the `sage-cli` crate. The pinned commit IS the verification for the
#      source build — the artifact is built from pinned source, so no
#      release-artifact checksum is needed.
#      (Override: an operator-supplied $SAGE_BIN is accepted only with
#      SAGE_PIN_VERIFIED=1, i.e. verified out-of-band by the operator.)
#   3. Creates the dedicated `spellbook` OS user (S2), the client group, and the
#      0600/0700 layout. Generates the wallet seeds ONCE (0600 files owned by
#      the spellbook user; nothing secret is printed).
#   4. Installs the daemon (pip, isolated venv as the spellbook user), writes
#      the default-off policy (D9), the systemd unit, and the two tokens (S7)
#      — the agent's request token goes to a 0600 file owned by the agent
#      user; only its PATH is printed.
#   5. Runs the §10 off-chain drill with a THROWAWAY key — never the real key.
#      Install completes when the drill passes (S14); the on-chain phases
#      print as a checklist and need their own explicit authorization.
#   6. Paper backup (§6), never on stdout: on a real terminal (stdin and
#      stdout both TTYs) `spellbook export` shows the words on /dev/tty,
#      pauses, clears the screen and asks for 3 SET 1 words back. Without a
#      terminal the install completes and prints how the backup leaves the
#      machine later: `sudo spellbook export` for a human at a terminal, or
#      `spellbook export --reveal-key` for the hosted backup page
#      (https://spellbook.awizard.dev/ceremony/backup.html; ciphertext
#      only). Then next steps (policy opt-in, directory entry §8).
#
# What it NEVER does: asks for keys, prints a mnemonic, a private key or a
# token (review S-05), transmits anything outward, touches the real muse
# key, auto-updates an existing install, or proceeds on an unverified
# release.

set -euo pipefail

REPO="https://github.com/awizardxch/Spellbook"
# Repo-vendored copy of the signed release artifacts (releases/<tag>/ in this
# repo). The installer tries the GitHub Release asset URLs first; the vendored
# copy is the fallback so upgrades keep working even if release-asset upload
# is unavailable. Either way the tarball is verified by sha256 AND by the
# pinned release-key signature before anything is installed.
VENDORED_BASE="https://raw.githubusercontent.com/awizardxch/Spellbook/main/releases"
SAGE_REPO="${SAGE_REPO:-https://github.com/xch-dev/sage}"
SAGE_COMMIT="f2ec89dd59d07227bed657bc268fc32ce97551f6"   # SPEC §3/D4
SPELLBOOK_USER="spellbook"
CLIENT_GROUP="spellbook-clients"
PREFIX="/opt/spellbook"
# Root-trusted install record (review S-29): the installer copy the upgrade
# wrapper runs, install.env and the installed VERSION live here, root:root,
# outside the spellbook-owned ${PREFIX}, so the spellbook user cannot
# rename a replacement into place.
ROOT_LIB="/usr/local/lib/spellbook"
SOCK_DIR="/run/spellbook"
SOCK_PATH="${SOCK_DIR}/spellbook.sock"
# The agent's copy of the request token: a 0600 file owned by the agent
# user, never echoed (review S-05). Override with SPELLBOOK_AGENT_TOKEN_FILE.
AGENT_TOKEN_FILE="${SPELLBOOK_AGENT_TOKEN_FILE:-/etc/spellbook/request.token}"

# Release-key fingerprint is published in the pinned town thread once
# Speechless generates it (open decision #7). Until then installs from a
# release tarball cannot verify provenance — and refuse to proceed.
RELEASE_KEY_FPR="${SPELLBOOK_RELEASE_KEY_FPR:-}"

NO_SAGE=0
NO_SAGE_SET=0
FROM_DIR=""
UPGRADE=0
AGENT_USER=""
HUMAN_USER="${SUDO_USER:-}"
SAGE_PIN_VERIFIED="${SAGE_PIN_VERIFIED:-}"

log()  { printf '[spellbook-install] %s\n' "$*"; }
warn() { printf '[spellbook-install] WARNING: %s\n' "$*" >&2; }
fail() { printf '[spellbook-install] FATAL: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required tool: $1"; }
norm_fpr() { echo "$1" | tr -d ' ' | tr 'a-f' 'A-F'; }   # canonical fingerprint form

# Canonical platform string for prebuilt Sage binaries (empty = unsupported).
detect_sage_platform() {
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64)  echo "linux-x86_64" ;;
    Linux/aarch64) echo "linux-aarch64" ;;
    Darwin/arm64)  echo "darwin-arm64" ;;
    Darwin/x86_64) echo "darwin-x86_64" ;;
    *)             echo "" ;;
  esac
}

# $1 = .asc file, $2 = data file. Returns 0 iff gpg reports exactly one
# GOODSIG + VALIDSIG from the pinned release key and nothing bad (review
# S-31: gpg also emits VALIDSIG next to EXPKEYSIG / REVKEYSIG, so VALIDSIG
# alone accepted an expired or revoked key). The keyring is $GNUPGHOME when
# set (the upgrade wrapper points it at a keyring holding only the key
# published on the canonical main branch), else root's default keyring.
verify_release_sig() {
  [ -n "${RELEASE_KEY_FPR:-}" ] || return 1
  local status sig_fpr
  status="$(gpg --batch --status-fd 1 --verify "$1" "$2" 2>/dev/null || true)"
  if printf '%s\n' "$status" \
      | grep -Eq '^\[GNUPG:\] (BADSIG|ERRSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|NO_PUBKEY) '; then
    return 1
  fi
  printf '%s\n' "$status" | grep -q '^\[GNUPG:\] GOODSIG ' || return 1
  [ "$(printf '%s\n' "$status" | grep -c '^\[GNUPG:\] VALIDSIG ')" = "1" ] || return 1
  sig_fpr="$(printf '%s\n' "$status" | awk '/^\[GNUPG:\] VALIDSIG /{print $3}')"
  [ -n "$sig_fpr" ] || return 1
  [ "$(norm_fpr "$sig_fpr")" = "$(norm_fpr "$RELEASE_KEY_FPR")" ]
}

# Copy a local prebuilt Sage tarball + its sidecar files into the staging dir.
# $1 = source tarball path, $2 = staging dir. Sidecars (.sha256, .asc,
# .sage-pin) are copied when present; a missing sidecar is decided by the
# verifier, not here. Always returns 0.
stage_local_prebuilt() {
  local src="$1" dir="$2" base
  base="$(basename "$src")"
  cp -p "$src" "${dir}/${base}"
  [ -f "${src}.sha256" ]  && cp -p "${src}.sha256"  "${dir}/${base}.sha256"
  [ -f "${src}.asc" ]     && cp -p "${src}.asc"     "${dir}/${base}.asc"
  [ -f "${src}.sage-pin" ] && cp -p "${src}.sage-pin" "${dir}/${base}.sage-pin"
  return 0
}

# Verify + stage a prebuilt Sage tarball already present as $1/$2 (dir/file).
# $3 is the pin-check mode:
#   strict   — explicit operator path ($SPELLBOOK_SAGE_PREBUILT): a missing
#              .sage-pin sidecar or a pin mismatch fails hard.
#   lenient  — auto-discovered candidate: a missing sidecar or pin mismatch
#              just skips it (return 1) so the next candidate can be tried.
#   network  — downloaded for the release being installed: the filename's
#              version already binds it to this release's pin, so a missing
#              sidecar is accepted (logged); a present-but-mismatched sidecar
#              fails hard.
# A FAILED checksum or signature fails hard in every mode — a bad binary is
# never quietly skipped over. On success sets SAGE_BIN_STAGED and returns 0.
use_prebuilt_sage() {
  local dir="$1" tgz="$2" mode="$3" pin
  if [ ! -f "${dir}/${tgz}.sha256" ]; then
    case "$mode" in
      strict|network) fail "prebuilt ${tgz} has no checksum file (${tgz}.sha256) — refusing to continue" ;;
      lenient)        log "skipping prebuilt ${tgz}: no checksum file"; return 1 ;;
    esac
  fi
  ( cd "$dir" && sha256sum -c "${tgz}.sha256" >/dev/null ) \
    || fail "prebuilt ${tgz} checksum mismatch — refusing to install"
  [ -f "${dir}/${tgz}.asc" ] \
    || fail "prebuilt ${tgz} is present but its signature is missing — refusing to continue"
  verify_release_sig "${dir}/${tgz}.asc" "${dir}/${tgz}" \
    || fail "prebuilt ${tgz} signature is not from the pinned release key — refusing to install"
  # Pin compatibility: the binary must have been built from the Sage commit
  # this installer pins. The release process records it in a <tgz>.sage-pin
  # sidecar next to the tarball (see releases/0.3.2/ for the convention).
  if [ ! -f "${dir}/${tgz}.sage-pin" ]; then
    case "$mode" in
      strict)  fail "prebuilt ${tgz} has no .sage-pin sidecar — cannot confirm it was built from the pinned Sage commit ${SAGE_COMMIT}" ;;
      lenient) log "skipping prebuilt ${tgz}: no .sage-pin record (this install pins ${SAGE_COMMIT})"; return 1 ;;
      network) log "prebuilt ${tgz}: no .sage-pin sidecar; pin compatibility by release version match" ;;
    esac
  else
    pin="$(cat "${dir}/${tgz}.sage-pin")"
    if [ "$pin" != "$SAGE_COMMIT" ]; then
      case "$mode" in
        strict|network) fail "prebuilt ${tgz} was built from Sage commit ${pin}, but this install pins ${SAGE_COMMIT} — refusing to install" ;;
        lenient)        log "skipping prebuilt ${tgz}: built from Sage commit ${pin}, want ${SAGE_COMMIT}"; return 1 ;;
      esac
    fi
  fi
  log "prebuilt sage ${tgz}: checksum + release-key signature + Sage pin OK"
  tar xzf "${dir}/${tgz}" -C "$dir" \
    || fail "prebuilt ${tgz} would not extract"
  [ -x "${dir}/sage" ] \
    || fail "prebuilt ${tgz} contains no executable sage binary"
  SAGE_BIN_STAGED="${dir}/sage"
  log "using prebuilt sage ${tgz} — skipping the source build"
}

# Try a prebuilt Sage binary for $1 (platform), local sources before network.
# On success sets SAGE_BIN_STAGED and returns 0.
# A missing prebuilt (not published for this release/platform) warns and
# returns 1 so the caller falls back to the source build. A FAILED checksum
# or signature fails hard — a bad binary is never quietly skipped over.
try_prebuilt_sage() {
  local platform="$1"
  local tgz="sage-${TAG}-${platform}.tar.gz"
  local dir="${WORK}/sage-prebuilt"
  mkdir -p "$dir" || return 1

  # 1. Explicit operator path: $SPELLBOOK_SAGE_PREBUILT -> a sage-*.tar.gz.
  if [ -n "${SPELLBOOK_SAGE_PREBUILT:-}" ]; then
    [ -f "$SPELLBOOK_SAGE_PREBUILT" ] \
      || fail "SPELLBOOK_SAGE_PREBUILT=${SPELLBOOK_SAGE_PREBUILT} is not a file"
    stage_local_prebuilt "$SPELLBOOK_SAGE_PREBUILT" "$dir"
    use_prebuilt_sage "$dir" "$(basename "$SPELLBOOK_SAGE_PREBUILT")" strict
    return 0
  fi

  # 2. Repo-vendored prebuilts under ${SRC}/releases/. This is what makes
  #    --from-dir installs quick: TAG is empty there, so the network lookup
  #    below can never hit, and without this step every local install pays
  #    the ~20-minute source compile. Prefer the tarball matching the source
  #    tree's own version, then the newest pin-compatible one (e.g. a 0.3.3
  #    tree reusing the signed 0.3.2 binary while the Sage pin is unchanged).
  if [ -n "${SRC:-}" ] && [ -d "${SRC}/releases" ]; then
    local srcver cand
    srcver="$(cat "${SRC}/VERSION" 2>/dev/null || true)"
    for cand in "${SRC}/releases/${srcver}/sage-${srcver}-${platform}.tar.gz" \
                $(ls "${SRC}/releases/"*/sage-*-"${platform}".tar.gz 2>/dev/null | sort -Vr); do
      [ -f "$cand" ] || continue
      stage_local_prebuilt "$cand" "$dir"
      if use_prebuilt_sage "$dir" "$(basename "$cand")" lenient; then
        return 0
      fi
    done
  fi

  # 3. Network: GitHub Release assets, then the repo-vendored copy.
  #    A wrapper-driven upgrade (--expect-sha256) takes the prebuilt only
  #    from the copy vendored on main: a GitHub Release asset is bound to
  #    nothing but the release key, and the key alone must not be enough
  #    to put a binary on this machine (review S-22).
  fetch_prebuilt_file() {  # $1 = file name
    if [ -z "$EXPECT_SHA256" ] \
        && curl -fsSL -o "${dir}/$1" "${REPO}/releases/download/${TAG}/$1" 2>/dev/null; then
      return 0
    fi
    curl -fsSL -o "${dir}/$1" "${VENDORED_BASE}/${TAG}/$1" 2>/dev/null
  }
  if ! fetch_prebuilt_file "${tgz}"; then
    warn "no prebuilt sage ${tgz} for release ${TAG} — building from source"
    return 1
  fi
  fetch_prebuilt_file "${tgz}.sha256" \
    || fail "prebuilt ${tgz} is published but its checksum file is missing — refusing to continue"
  fetch_prebuilt_file "${tgz}.asc" \
    || fail "prebuilt ${tgz} is published but its signature is missing — refusing to continue"
  use_prebuilt_sage "$dir" "$tgz" network
  return 0
}

usage() {
  echo "usage: bash install.sh <tag> [--upgrade] [--no-sage] [--agent-user NAME] [--human-user NAME]"
  echo "       bash install.sh --from-dir DIR [--upgrade] [--no-sage] [--agent-user NAME] [--human-user NAME]"
  echo ""
  echo "  --upgrade        key-preserving upgrade of an existing install: replaces"
  echo "                   code/venv/systemd assets only. Never touches seed.key /"
  echo "                   std_seed.key / tokens / config / ledger / Sage data."
  echo "                   With a signed <tag> this is the agent self-serve path"
  echo "                   (via the spellbook-upgrade wrapper); --from-dir with"
  echo "                   --upgrade is human-driven (no signature to verify)."
  echo "                   Downgrades are the human's call — the agent wrapper"
  echo "                   refuses them, install.sh obeys."
  echo "  --restore FILE   restore from backup: FILE has two lines — seed.key hex"
  echo "                   (64 chars) then std_seed.key hex (128 chars). Uses these"
  echo "                   instead of generating fresh keys. The key holder (root or"
  echo "                   the daemon user, never the agent) writes it with"
  echo "                   'spellbook-ceremony restore ENVELOPE --out FILE' from the"
  echo "                   hosted restore page's envelope. FILE is shredded after use."
  echo "  --expect-sha256 HEX  refuse the <tag> tarball unless its SHA-256 is HEX"
  echo "                   (the upgrade wrapper passes the hash published on main)"
  echo "  --no-sage        install EVM-only (Chia/Sage skipped; SPEC primary deliverable)"
  echo "  --agent-user     OS user the conversational agent runs as (required; in"
  echo "                   --upgrade mode defaults to the value in install.env)"
  echo "  --human-user     OS user whose tooling holds the approve token (default: \$SUDO_USER;"
  echo "                   in --upgrade mode defaults to the value in install.env)"
  echo "  --as-agent       the agent is running this install itself (self-install"
  echo "                   on the agent's own machine). Prints a structured HANDOFF"
  echo "                   block at the end: what the agent keeps (the PATH of its"
  echo "                   request token file) vs what goes to the human (approve"
  echo "                   token file location; the paper backup, which leaves the"
  echo "                   machine only by 'spellbook export' — on the human's"
  echo "                   terminal, or encrypted to the hosted backup page's reveal key)."
  echo "                   Nothing secret is printed either way."
  exit 2
}

TAG=""
RESTORE_FILE=""
EXPECT_SHA256=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-sage) NO_SAGE=1; NO_SAGE_SET=1; shift ;;
    --upgrade) UPGRADE=1; shift ;;
    --restore) RESTORE_FILE="${2:-}"; shift 2 ;;
    --from-dir) FROM_DIR="${2:-}"; shift 2 ;;
    --expect-sha256) EXPECT_SHA256="${2:-}"; shift 2 ;;
    --agent-user) AGENT_USER="${2:-}"; shift 2 ;;
    --human-user) HUMAN_USER="${2:-}"; shift 2 ;;
    --as-agent) AS_AGENT=1; shift ;;
    -h|--help) usage ;;
    *) [ -z "$TAG" ] && [ -z "$FROM_DIR" ] && TAG="$1" || usage; shift ;;
  esac
done
[ -n "$TAG" ] || [ -n "$FROM_DIR" ] || usage
if [ -n "$EXPECT_SHA256" ]; then
  [ -n "$TAG" ] || fail "--expect-sha256 needs a release <tag>"
  printf '%s\n' "$EXPECT_SHA256" | grep -Eqx '[0-9a-f]{64}' \
    || fail "--expect-sha256 wants 64 lowercase hex characters"
fi

# --restore and --upgrade are mutually exclusive: restore loads backed-up keys
# into a FRESH install; upgrade preserves the keys already on disk.
if [ -n "$RESTORE_FILE" ] && [ "$UPGRADE" = "1" ]; then
  fail "--restore and --upgrade are mutually exclusive"
fi
if [ -n "$RESTORE_FILE" ]; then
  [ -f "$RESTORE_FILE" ] || fail "--restore file not found: $RESTORE_FILE"
fi

# --upgrade: fill user flags from the install record (flags still win), and
# require an existing healthy install. Everything below treats --upgrade as
# "replace code, never identity".
if [ "$UPGRADE" = "1" ]; then
  [ -f "${PREFIX}/VERSION" ] \
    || fail "no install at ${PREFIX} — run a fresh install first (no --upgrade)"
  # The record lives in ${ROOT_LIB}; installs made before review S-29 kept
  # it in ${PREFIX}, which is accepted only when it is a root-owned
  # regular file (a human-run migration; the new wrapper never reads it).
  INSTALL_ENV="${ROOT_LIB}/install.env"
  if [ ! -f "$INSTALL_ENV" ]; then
    INSTALL_ENV="${PREFIX}/install.env"
    { [ -f "$INSTALL_ENV" ] && [ ! -L "$INSTALL_ENV" ] \
      && [ "$(stat -c '%u' "$INSTALL_ENV")" = "0" ]; } \
      || fail "install record missing (${ROOT_LIB}/install.env) — human-driven reinstall needed"
    warn "migrating the install record from ${PREFIX} to ${ROOT_LIB}"
  fi
  env_val() { grep -E "^${1}=" "$INSTALL_ENV" | cut -d= -f2- | tr -d '"'; }
  [ -n "$AGENT_USER" ] || AGENT_USER="$(env_val SPELLBOOK_AGENT_USER)"
  [ -n "$HUMAN_USER" ] || HUMAN_USER="$(env_val SPELLBOOK_HUMAN_USER)"
  [ "$NO_SAGE_SET" = "1" ] || NO_SAGE="$(env_val SPELLBOOK_NO_SAGE)"
  ENV_SAGE_COMMIT="$(env_val SPELLBOOK_SAGE_COMMIT)"
  # A human-run upgrade reuses the pinned fingerprint from the root-owned
  # record; the wrapper passes it explicitly.
  [ -n "$RELEASE_KEY_FPR" ] || RELEASE_KEY_FPR="$(env_val SPELLBOOK_RELEASE_KEY_FPR)"
  ENV_HTTPS_PROXY="$(env_val SPELLBOOK_HTTPS_PROXY || true)"
  ENV_HTTP_PROXY="$(env_val SPELLBOOK_HTTP_PROXY || true)"
  ENV_NO_PROXY="$(env_val SPELLBOOK_NO_PROXY || true)"
  log "upgrade mode: installed version $(cat "${PREFIX}/VERSION"), identity will be preserved"
fi
[ -n "$AGENT_USER" ] || fail "--agent-user is required (the OS user your agent runs as)"

# Proxy (hosts whose egress goes through one, e.g. cloud agent VMs): taken
# from this install's environment, else, on --upgrade, from the install
# record. It is recorded in install.env so the root upgrade wrapper, which
# refuses proxy variables from its caller, can pass it to git and to this
# installer, and written into the daemon's unit for its own RPC calls.
PROXY_HTTPS="${https_proxy:-${HTTPS_PROXY:-${ENV_HTTPS_PROXY:-}}}"
PROXY_HTTP="${http_proxy:-${HTTP_PROXY:-${ENV_HTTP_PROXY:-}}}"
PROXY_NO="${no_proxy:-${NO_PROXY:-${ENV_NO_PROXY:-}}}"
valid_proxy_url() {
  [ -z "$1" ] && return 0
  printf '%s\n' "$1" \
    | grep -Eqx '(https?|socks5h?)://([A-Za-z0-9._~%!+-]+(:[A-Za-z0-9._~%!+-]*)?@)?[A-Za-z0-9.-]+(:[0-9]{1,5})?/?'
}
valid_proxy_url "$PROXY_HTTPS" || fail "https_proxy is not a proxy URL (scheme://host[:port])"
valid_proxy_url "$PROXY_HTTP" || fail "http_proxy is not a proxy URL (scheme://host[:port])"
{ [ -z "$PROXY_NO" ] || printf '%s\n' "$PROXY_NO" | grep -Eqx '[A-Za-z0-9.*:/_-]+(,[A-Za-z0-9.*:/_-]+)*'; } \
  || fail "no_proxy is not a comma-separated host list"
if [ -n "$PROXY_HTTPS" ]; then export https_proxy="$PROXY_HTTPS" HTTPS_PROXY="$PROXY_HTTPS"; fi
if [ -n "$PROXY_HTTP" ]; then export http_proxy="$PROXY_HTTP" HTTP_PROXY="$PROXY_HTTP"; fi
if [ -n "$PROXY_NO" ]; then export no_proxy="$PROXY_NO" NO_PROXY="$PROXY_NO"; fi
[ "$(id -u)" = "0" ] || fail "run as root (it creates the ${SPELLBOOK_USER} user)"
id "$AGENT_USER" >/dev/null 2>&1 || fail "agent user '$AGENT_USER' does not exist"
if [ -n "$HUMAN_USER" ]; then
  id "$HUMAN_USER" >/dev/null 2>&1 || fail "human user '$HUMAN_USER' does not exist"
else
  fail "cannot determine the human user: pass --human-user NAME"
fi
if [ "$AGENT_USER" = "$HUMAN_USER" ]; then
  warn "agent and human share one OS user. S2/S7 are weakened: the approve token"
  warn "must NEVER be at rest here (P5) — the human's tooling must prompt per use,"
  warn "ideally from a separate device (O5)."
fi

need curl; need sha256sum; need gpg; need tar; need useradd; need runuser
need systemctl; need python3; need id; need getent

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
# Resolve the installer's own path BEFORE cd "$WORK" below: $0 may be a
# relative path (e.g. `bash install.sh`), which stops resolving once we
# leave the invocation directory. The pinned copy for the upgrade wrapper
# needs the real file.
INSTALLER_SRC="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
[ -f "$INSTALLER_SRC" ] || fail "cannot locate installer source at $INSTALLER_SRC"
chmod 755 "$WORK"   # the spellbook user must traverse it (pip install runs as spellbook)
cd "$WORK"

# ---------------------------------------------------------------- 1. fetch + verify release
if [ -n "$FROM_DIR" ]; then
  warn "--from-dir: skipping download and signature verification (local test only)."
  SRC="$(cd "$FROM_DIR" && pwd)"
  [ -f "$SRC/pyproject.toml" ] || fail "$SRC does not look like the Spellbook source tree"
else
  log "fetching release ${TAG} ..."
  fetch_release_file() {  # $1 = local filename, $2 = remote asset filename
    if curl -fsSL -o "$1" "${REPO}/releases/download/${TAG}/$2" 2>/dev/null; then
      return 0
    fi
    warn "release asset $2 not on releases/download — trying repo-vendored copy"
    curl -fsSL -o "$1" "${VENDORED_BASE}/${TAG}/$2" \
      || fail "could not fetch $2 (tried GitHub Release assets and repo-vendored releases/${TAG}/)"
  }
  fetch_release_file "spellbook-${TAG}.tar.gz"     "spellbook-${TAG}.tar.gz"
  fetch_release_file "spellbook-${TAG}.sha256"     "spellbook-${TAG}.tar.gz.sha256"
  fetch_release_file "spellbook-${TAG}.tar.gz.asc" "spellbook-${TAG}.tar.gz.asc"

  log "verifying checksum ..."
  sha256sum -c "spellbook-${TAG}.sha256" || fail "checksum mismatch — refusing to install"
  if [ -n "$EXPECT_SHA256" ]; then
    # The hash the upgrade wrapper read from the canonical main branch
    # (review S-22): a tarball signed by the release key but not the one
    # published on main is refused.
    [ "$(sha256sum "spellbook-${TAG}.tar.gz" | awk '{print $1}')" = "$EXPECT_SHA256" ] \
      || fail "tarball SHA-256 differs from the hash published on main — refusing to install"
    log "tarball matches the hash published on main"
  fi

  if [ -n "$RELEASE_KEY_FPR" ]; then
    log "verifying release signature ..."
    # The release public key must be imported out-of-band (see README: the
    # fingerprint is pinned in the town thread; import the key, compare its
    # fingerprint yourself). We trust the signature ONLY if gpg reports a
    # good, unexpired, unrevoked signature AND the signer's fingerprint
    # equals the pinned value (verify_release_sig). Any other key is refused.
    verify_release_sig "spellbook-${TAG}.tar.gz.asc" "spellbook-${TAG}.tar.gz" \
      || fail "signature missing, bad, expired, revoked or not from the pinned release key — refusing to install"
    log "signature OK (release key $(norm_fpr "$RELEASE_KEY_FPR"))"
  else
    fail "no release-key fingerprint configured (SPELLBOOK_RELEASE_KEY_FPR). refusing to install unverified code."
  fi

  tar xzf "spellbook-${TAG}.tar.gz"
  SRC="${WORK}/spellbook-${TAG}"
fi
[ -f "$SRC/pyproject.toml" ] || fail "source tree has no pyproject.toml"
log "source: $SRC"

# ---------------------------------------------------------------- 2. Sage CLI, pinned commit
# SPEC §3/D4 + §10 step 1 (P9): the Sage CLI comes from the pinned commit —
# preferably as a release-signed prebuilt binary (SHA-256 + release-key
# signature verified exactly like the release tarball, plus a .sage-pin
# sidecar proving it was built from the pinned commit), with the source
# build as the fallback. Prebuilt lookup order: $SPELLBOOK_SAGE_PREBUILT
# (explicit operator path), repo-vendored releases/ under the source tree
# (this is what keeps --from-dir installs quick), then the network
# (GitHub Release assets, then the repo-vendored copy). The source build
# clones the repo, checks out the exact commit, and asserts
# `git rev-parse HEAD` equals the pin before compiling; a version string is
# never trusted on its own.
# SPELLBOOK_SAGE_SOURCE=1 forces the source build.
#
# Upgrade fast path: if the pin in this release equals the pin the machine
# was installed with AND the installed binary is executable, the Sage build
# (minutes of compile) is skipped and the existing binary is kept. Sage data
# is never touched by upgrades either way.
CHIA_ENABLED=true
SAGE_BIN_STAGED=""   # path under $WORK; copied into ${PREFIX}/bin in §3
SKIP_SAGE_BUILD=0
if [ "$UPGRADE" = "1" ] && [ "$NO_SAGE" -eq 0 ] \
    && [ -n "${ENV_SAGE_COMMIT:-}" ] \
    && [ "$SAGE_COMMIT" = "$ENV_SAGE_COMMIT" ] \
    && [ -x "${PREFIX}/bin/sage" ]; then
  log "Sage pin unchanged (${SAGE_COMMIT}) — keeping installed binary"
  SAGE_BIN_STAGED="KEEP"
  SKIP_SAGE_BUILD=1
fi
if [ "$SKIP_SAGE_BUILD" = "1" ]; then
  : # fast path taken above
elif [ "$NO_SAGE" -eq 1 ]; then
  log "--no-sage: EVM-only install (Chia support can be added later)"
  CHIA_ENABLED=false
elif [ -n "${SAGE_BIN:-}" ] && [ "$SAGE_PIN_VERIFIED" = "1" ]; then
  # Operator-supplied binary, verified out-of-band by the operator.
  [ -x "$SAGE_BIN" ] || fail "SAGE_BIN is not executable: $SAGE_BIN"
  warn "SAGE_PIN_VERIFIED=1: trusting operator-supplied sage binary at ${SAGE_BIN}"
  SAGE_BIN_STAGED="$SAGE_BIN"
elif [ -n "${SAGE_BIN:-}" ]; then
  fail "SAGE_BIN was given without SAGE_PIN_VERIFIED=1 — refusing to trust an unverified binary. Verify it out-of-band and re-run with SAGE_PIN_VERIFIED=1, or unset SAGE_BIN to build from the pinned commit."
else
  # Prebuilt sage first (release-signed; verified exactly like the release
  # tarball). Missing prebuilt -> warn + source build. SPELLBOOK_SAGE_SOURCE=1
  # forces the source build.
  SAGE_WANT_SOURCE=1
  if [ -z "${SPELLBOOK_SAGE_SOURCE:-}" ]; then
    SAGE_PLATFORM="$(detect_sage_platform)"
    if [ -z "$SAGE_PLATFORM" ]; then
      warn "no prebuilt sage for $(uname -s)/$(uname -m) — building from source"
    elif try_prebuilt_sage "$SAGE_PLATFORM"; then
      SAGE_WANT_SOURCE=0
    fi
  else
    log "SPELLBOOK_SAGE_SOURCE=1: building sage from the pinned commit"
  fi
  if [ "$SAGE_WANT_SOURCE" = "1" ]; then
    need git; need cargo
    # The pinned Sage source uses edition2024 — cargo/rustc >= 1.85 is required.
    # (Distro cargo, e.g. apt's 1.75, dies with "feature `edition2024` is required".)
    CARGO_VER="$(cargo --version 2>/dev/null | awk '{print $2}')"
    [ -n "$CARGO_VER" ] && [ "$(printf '1.85.0\n%s\n' "$CARGO_VER" | sort -V | head -n1)" = "1.85.0" ] \
      || fail "cargo ${CARGO_VER:-unknown} is too old for the Sage build (needs >= 1.85 for edition2024). Install a current stable toolchain: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable"
    # bindgen (aws-lc-sys and friends) needs libclang at build time.
    # NOTE: no `grep -q` here — under `set -o pipefail`, grep -q exits on the
    # first match and ldconfig can die of SIGPIPE, failing this check ~10% of
    # runs. Plain grep drains the pipe, so the exit status is real.
    [ -n "$(ldconfig -p 2>/dev/null | grep libclang || true)" ] \
      || fail "libclang not found — the Sage build needs it (bindgen). On Debian/Ubuntu: apt-get install -y libclang-dev clang"
    # Persistent target dir, namespaced by Sage pin: a killed or re-run build
    # resumes instead of recompiling from zero (the bulk of the time is
    # pin-stable registry deps). Safe to delete at any time; the operator's own
    # CARGO_TARGET_DIR is honored when set.
    SAGE_TARGET_BASE="${SPELLBOOK_SAGE_TARGET_BASE:-/var/cache/spellbook/sage-target}"
    SAGE_TARGET_DIR="${CARGO_TARGET_DIR:-${SAGE_TARGET_BASE}/${SAGE_COMMIT}}"
    mkdir -p "$SAGE_TARGET_DIR" \
      || fail "could not create Sage target dir at $SAGE_TARGET_DIR"
    export CARGO_TARGET_DIR="$SAGE_TARGET_DIR"
    # The Sage release build needs several GB in the target dir. /tmp is often
    # a small tmpfs — if the target base lives somewhere tight, move it:
    # SPELLBOOK_SAGE_TARGET_BASE=/roomy/path (or CARGO_TARGET_DIR directly).
    TARGET_FREE_KB="$(df -k "$SAGE_TARGET_DIR" 2>/dev/null | awk 'NR==2 {print $4}')"
    { [ -n "$TARGET_FREE_KB" ] && [ "$TARGET_FREE_KB" -ge 5242880 ]; } \
      || fail "only ${TARGET_FREE_KB:-unknown} KB free under $SAGE_TARGET_DIR — the Sage build needs ~5 GB. Set SPELLBOOK_SAGE_TARGET_BASE (or CARGO_TARGET_DIR) to a roomier filesystem and re-run."
    log "building sage-cli from pinned commit ${SAGE_COMMIT} (target dir: $SAGE_TARGET_DIR) ..."
    SAGE_SRC="${WORK}/sage-src"
    git init -q "$SAGE_SRC"
    git -C "$SAGE_SRC" remote add origin "$SAGE_REPO"
    # Shallow-fetch just the pinned commit: less to download, hash still exact.
    git -C "$SAGE_SRC" fetch --depth 1 origin "$SAGE_COMMIT" \
      || fail "could not fetch Sage commit ${SAGE_COMMIT} from ${SAGE_REPO}"
    git -C "$SAGE_SRC" checkout -q FETCH_HEAD
    HEAD="$(git -C "$SAGE_SRC" rev-parse HEAD)"
    [ "$HEAD" = "$SAGE_COMMIT" ] \
      || fail "Sage checkout is ${HEAD}, not the pinned ${SAGE_COMMIT} — refusing to build"
    log "Sage source verified at pinned commit ${HEAD}"
    # Memory-aware cargo parallelism: a release rustc job can hold ~2 GB, so
    # cap jobs at available-RAM/2GB (and at nproc). An explicit CARGO_BUILD_JOBS
    # from the operator is always honored. This keeps the build alive on small
    # boxes instead of dying silently to the OOM killer mid-compile.
    if [ -z "${CARGO_BUILD_JOBS:-}" ]; then
      MEM_MB="$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null)"
      [ -n "$MEM_MB" ] || MEM_MB="$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null)"
      NPROC="$(nproc 2>/dev/null || echo 2)"
      if [ -n "$MEM_MB" ] && [ "$MEM_MB" -gt 0 ] 2>/dev/null; then
        MEM_JOBS=$(( MEM_MB / 2048 ))
        [ "$MEM_JOBS" -ge 1 ] || MEM_JOBS=1
        [ "$NPROC" -lt "$MEM_JOBS" ] && MEM_JOBS="$NPROC"
        export CARGO_BUILD_JOBS="$MEM_JOBS"
        log "cargo build jobs: $MEM_JOBS (cpus=$NPROC, available RAM=${MEM_MB}MB)"
      else
        log "could not read available RAM — leaving cargo parallelism at its default"
      fi
    else
      log "cargo build jobs: ${CARGO_BUILD_JOBS} (operator override)"
    fi
    # Build with a heartbeat. The release compile runs 20+ minutes with no
    # output, so log progress every minute: elapsed time plus the crate
    # currently compiling. A silent death (OOM kill, lost session) then shows
    # up as a heartbeat that simply stops, instead of a mystery.
    SAGE_BUILD_LOG="${WORK}/sage-build.log"
    case "${SPELLBOOK_BUILD_HEARTBEAT_SECS:-60}" in
      ''|*[!0-9]*|0) HEARTBEAT_SECS=60 ;;
      *)             HEARTBEAT_SECS="${SPELLBOOK_BUILD_HEARTBEAT_SECS}" ;;
    esac
    ( cd "$SAGE_SRC" && cargo build --release -p sage-cli >"$SAGE_BUILD_LOG" 2>&1 ) &
    SAGE_BUILD_PID=$!
    SAGE_BUILD_START="$(date +%s)"
    while kill -0 "$SAGE_BUILD_PID" 2>/dev/null; do
      sleep "$HEARTBEAT_SECS"
      kill -0 "$SAGE_BUILD_PID" 2>/dev/null || break
      SAGE_ELAPSED=$(( $(date +%s) - SAGE_BUILD_START ))
      SAGE_LAST_CRATE="$(grep -o 'Compiling [^ ]*' "$SAGE_BUILD_LOG" 2>/dev/null | tail -1)"
      log "sage build running (${SAGE_ELAPSED}s elapsed${SAGE_LAST_CRATE:+, $SAGE_LAST_CRATE} ...) ..."
    done
    wait "$SAGE_BUILD_PID" \
      || fail "sage-cli build failed — last 30 lines of the build log:$(tail -30 "$SAGE_BUILD_LOG" 2>/dev/null | sed 's/^/  /')"
    SAGE_BIN_STAGED="${CARGO_TARGET_DIR}/release/sage"
    [ -x "$SAGE_BIN_STAGED" ] \
      || fail "sage-cli build produced no binary at $SAGE_BIN_STAGED"
  fi
fi

# ---------------------------------------------------------------- 3. OS user + layout (S2)
if ! id "${SPELLBOOK_USER}" >/dev/null 2>&1; then
  log "creating user ${SPELLBOOK_USER} ..."
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SPELLBOOK_USER}"
fi
# A writable HOME for the venv's pip cache (the account itself has no home).
mkdir -p /home/"${SPELLBOOK_USER}"
chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" /home/"${SPELLBOOK_USER}"
chmod 700 /home/"${SPELLBOOK_USER}"
if ! getent group "${CLIENT_GROUP}" >/dev/null; then
  log "creating group ${CLIENT_GROUP} ..."
  groupadd --system "${CLIENT_GROUP}"
fi
usermod -a -G "${CLIENT_GROUP}" "${AGENT_USER}"
usermod -a -G "${CLIENT_GROUP}" "${HUMAN_USER}"
usermod -a -G "${CLIENT_GROUP}" "${SPELLBOOK_USER}"  # so the daemon may chgrp its socket

log "creating ${PREFIX} ..."
mkdir -p "${PREFIX}"
chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}"
chmod 0700 "${PREFIX}"

# The verified sage binary lives at one canonical path under the prefix —
# this is what the daemon will invoke (§10 step 1). Built from the pinned
# commit in §2, or copied from the operator-verified SAGE_BIN override.
SAGE_BIN_FINAL=""
if [ "$CHIA_ENABLED" = true ]; then
  mkdir -p "${PREFIX}/bin"
  # The daemon runs as SPELLBOOK_USER and must traverse bin/ to exec sage —
  # the dir inherits root ownership/umask from mkdir, so fix it explicitly
  # (the binary alone being 0755 is not enough).
  chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/bin"
  chmod 0755 "${PREFIX}/bin"
  if [ "$SAGE_BIN_STAGED" = "KEEP" ]; then
    log "keeping installed sage binary (pin unchanged)"
    SAGE_BIN_FINAL="${PREFIX}/bin/sage"
  else
    cp "$SAGE_BIN_STAGED" "${PREFIX}/bin/sage"
    chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/bin/sage"
    SAGE_BIN_FINAL="${PREFIX}/bin/sage"
  fi
  chmod 0755 "${PREFIX}/bin/sage"
  SAGE_BIN_FINAL="${PREFIX}/bin/sage"
  log "installed verified sage binary at ${SAGE_BIN_FINAL}"
  # Smoke-test the installed binary. The pinned sage-cli exposes no --version
  # flag (clap rejects it), so --help is the test — it still exercises real
  # startup, including the AWS-LC provider install in main(). Testing the
  # installed copy (not the staged one) also covers the upgrade fast path
  # ("KEEP"). Never swallow the output: a bare "failed" cost hours to diagnose.
  if ! SAGE_SMOKE_OUT="$("$SAGE_BIN_FINAL" --help 2>&1)"; then
    fail "sage smoke test ('sage --help') failed. Output: ${SAGE_SMOKE_OUT:-<empty>}"
  fi
  log "sage ready (smoke test passed)"
  # Sage's data home (DB + mTLS certs live under <home>/com.rigidnetwork.sage).
  # The daemon starts `sage rpc start` with XDG_DATA_HOME pointed here, so a
  # fresh install is ready to drill with no extra steps.
  mkdir -p "${PREFIX}/sage"
  chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/sage"
  chmod 0700 "${PREFIX}/sage"
  log "sage data home at ${PREFIX}/sage"
fi

VENV="${PREFIX}/venv"
if [ ! -x "${VENV}/bin/python" ]; then
  log "creating isolated venv ..."
  runuser -u "${SPELLBOOK_USER}" -- python3 -m venv "${VENV}"
fi

# ---------------------------------------------------------------- 4. daemon + default-off policy (D9)
# Stage the source where the spellbook user can read it (the download dir is
# root-700; a --from-dir checkout may not be readable either).
STAGE="${WORK}/stage"
mkdir -p "${STAGE}"
if [ -n "$FROM_DIR" ]; then
  tar --exclude=.venv --exclude=.git -cf - -C "$SRC" . | tar -xf - -C "$STAGE"
else
  cp -r "${SRC}/." "$STAGE/"
fi
chown -R "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "$STAGE"

# Upgrade preflight: the new daemon refuses to start on settings it does not
# understand. Find that out with the new code while the old daemon is still
# installed and running, not after it has been replaced.
if [ "$UPGRADE" = "1" ]; then
  log "checking the existing settings against the new version ..."
  PREFLIGHT="$(runuser -u "${SPELLBOOK_USER}" -- env "PYTHONPATH=${STAGE}/src" \
    PYTHONDONTWRITEBYTECODE=1 "${VENV}/bin/python" - "$PREFIX" 2>&1 <<'EOF'
import sys
try:
    from spellbook.config import load_config, load_policy
    load_config(sys.argv[1])
    p = load_policy(sys.argv[1])
except ImportError as e:   # a broken install is what an upgrade repairs
    print(f"settings not checked before the upgrade ({e})")
    sys.exit()
except Exception as e:
    sys.exit(f"{type(e).__name__}: {e}")
for chain, asset in sorted(set(p.auto_approve_below) - set(p.daily_velocity_cap)):
    print(f"auto_approve_below for {chain}:{asset} has no daily_velocity_cap: "
          "small payments will wait for your approval until it does.")
EOF
)" || fail "the new version would not start with the settings in ${PREFIX}: ${PREFLIGHT}
The installed daemon was not replaced and keeps running. Correct the file and run the upgrade again."
  if [ -n "$PREFLIGHT" ]; then warn "$PREFLIGHT"; fi
fi

log "installing the spellbook package ..."
# Upgrade mode: force-reinstall over the existing package so changed files
# are actually replaced (a plain `pip install` would see "already satisfied"
# and leave stale code in place).
PIP_REINSTALL=""
[ "$UPGRADE" = "1" ] && PIP_REINSTALL="--force-reinstall"
# shellcheck disable=SC2086
runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/pip" install --quiet $PIP_REINSTALL "$STAGE" \
  || fail "pip install failed"

AGENT_UID="$(id -u "$AGENT_USER")"
HUMAN_UID="$(id -u "$HUMAN_USER")"

# The wallet seed: generated ONCE, as the spellbook user, 0600. Its words
# are never printed here; `spellbook export` shows them in §6 (review S-05).
# Upgrade mode never touches key material: it must already be there, 0600.
# A missing key is a broken identity, not a repairable install — refuse and
# send the human to recovery instead of generating a new key (that would
# silently strand funds at the old addresses).
if [ "$UPGRADE" = "1" ]; then
  for k in seed.key std_seed.key; do
    [ -f "${PREFIX}/$k" ] || fail "${PREFIX}/$k missing — broken wallet identity; refusing to re-key (recovery is the human's call)"
  done
  log "key material present (untouched by upgrade)"
elif [ -n "$RESTORE_FILE" ]; then
  # Restore from backup: the key holder (root or the daemon user, never the
  # agent; review S-17) opened the human's restore envelope from the hosted
  # restore page with `spellbook-ceremony restore`, which wrote the two hex
  # keys to RESTORE_FILE. Validate and install them instead of generating
  # fresh keys.
  [ ! -e "${PREFIX}/seed.key" ] || fail "${PREFIX}/seed.key already exists — this machine looks installed. Refusing to overwrite; uninstall first."
  [ ! -e "${PREFIX}/std_seed.key" ] || fail "${PREFIX}/std_seed.key already exists — this machine looks installed. Refusing to overwrite; uninstall first."
  log "restoring keys from backup ..."
  RESTORE_SEED_HEX="$(sed -n '1p' "$RESTORE_FILE" | tr -d ' \t\r\n')"
  RESTORE_STD_HEX="$(sed -n '2p' "$RESTORE_FILE" | tr -d ' \t\r\n')"
  case "$RESTORE_SEED_HEX" in
    *[!0-9a-fA-F]*) fail "restore file line 1: not hex" ;;
  esac
  case "$RESTORE_STD_HEX" in
    *[!0-9a-fA-F]*) fail "restore file line 2: not hex" ;;
  esac
  [ "${#RESTORE_SEED_HEX}" = "64" ] || fail "restore file line 1: expected 64 hex chars (32-byte seed), got ${#RESTORE_SEED_HEX}"
  [ "${#RESTORE_STD_HEX}" = "128" ] || fail "restore file line 2: expected 128 hex chars (64-byte std seed), got ${#RESTORE_STD_HEX}"
  ( umask 077
    printf '%s' "$RESTORE_SEED_HEX" > "${PREFIX}/seed.key"
    printf '%s' "$RESTORE_STD_HEX" > "${PREFIX}/std_seed.key" )
  unset RESTORE_SEED_HEX RESTORE_STD_HEX
  chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/seed.key" "${PREFIX}/std_seed.key"
  chmod 0600 "${PREFIX}/seed.key" "${PREFIX}/std_seed.key"
  # Shred the restore file — the keys now live only in ${PREFIX} (0600).
  shred -u "$RESTORE_FILE" 2>/dev/null || rm -f "$RESTORE_FILE"
  log "keys restored from backup (restore file shredded)"
  # No fresh backup to show — the human already has these words on paper.
  # A restore writes no std_entropy.key, so `spellbook export` shows SET 2
  # only and says SET 1 lives on the paper copy.
else
[ ! -e "${PREFIX}/seed.key" ] || fail "${PREFIX}/seed.key already exists — this machine looks installed. Refusing to overwrite; uninstall first."
log "generating the wallet seed (once) ..."
SEED_HEX="$(runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" -c \
  "from spellbook.seed import generate_entropy; print(generate_entropy().hex())")"
( umask 077; printf '%s' "$SEED_HEX" > "${PREFIX}/seed.key" )
unset SEED_HEX
chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/seed.key"
chmod 0600 "${PREFIX}/seed.key"

# The standard-recovery wallet: a SECOND, independent 24-word BIP-39
# mnemonic whose keys derive the way stock wallets do (Sage / MetaMask).
# The daemon uses these keys (key_derivation=standard in the config below),
# so the standard backup is the primary recovery path; the KDF seed above
# stays as the daemon-native secondary. The script prints PUBLIC material
# only (addresses, file paths); it writes std_seed.key and std_entropy.key
# (0600), and the words are shown in §6 by `spellbook export`, never on
# this script's stdout (review S-05).
[ ! -e "${PREFIX}/std_seed.key" ] || fail "${PREFIX}/std_seed.key already exists — this machine looks installed. Refusing to overwrite; uninstall first."
[ ! -e "${PREFIX}/std_entropy.key" ] || fail "${PREFIX}/std_entropy.key already exists — this machine looks installed. Refusing to overwrite; uninstall first."
log "generating the standard-recovery wallet (once) ..."
runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" \
  "${SRC}/scripts/make_standard_wallet.py" "${PREFIX}" \
  || fail "standard-recovery wallet creation failed"
fi

# Upgrade mode never rewrites config: the human's policy knobs stay exactly
# as they set them. The existing config must at least parse, or the upgrade
# stops rather than booting new code over a broken config.
if [ "$UPGRADE" = "1" ]; then
  log "keeping existing config (upgrade never rewrites it)"
  runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" -c \
    "import json; json.load(open('${PREFIX}/spellbook.json'))" \
    || fail "existing spellbook.json does not parse — refusing to upgrade over a broken config"
else
log "writing config ..."
runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" - "$PREFIX" "$AGENT_UID" "$HUMAN_UID" "$CHIA_ENABLED" "$SAGE_BIN_FINAL" <<'EOF'
import json, sys
prefix, agent_uid, human_uid, chia = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4] == "true"
sage_bin = sys.argv[5] or None
cfg = {
    "seed_path": f"{prefix}/seed.key",
    # Two-mnemonic wallet model (SPEC §2b). The daemon's LIVE keys are the
    # standard-recovery set below (Sage/MetaMask-compatible); the KDF seed
    # above stays as the daemon-native secondary recovery path. Existing
    # installs carry no key_derivation flag and default to "kdf" — untouched.
    "key_derivation": "standard",
    "std_seed_path": f"{prefix}/std_seed.key",
    "labels": ["default"],
    "chia_enabled": chia,
    "sage_bin": sage_bin,   # verified sage CLI (§10 step 1); null with --no-sage
    # Chia/Sage wiring (§10 phase 1): the daemon spawns `sage rpc start`
    # with XDG_DATA_HOME=sage_data_home, so Sage keeps its DB + mTLS certs
    # at <sage_data_home>/com.rigidnetwork.sage. mainnet spends stay gated
    # behind chia.mainnet_submit_enabled (separate authorization).
    # Dual-network wallet: ONE seed serves testnet11 AND mainnet (the KDF
    # derives per-chain keys; only the bech32m HRP differs, txch1 vs xch1),
    # so the paper backup shown at install covers both networks. `network`
    # is the active network — testnet11 default; flips to mainnet once
    # mainnet is authorized. `relay_urls` holds one relay per network
    # (each relay pins its own RELAY_NETWORK); empty string = unconfigured,
    # and the daemon fails closed on a missing relay for the active net.
    "chia": ({
        "sage_bin": sage_bin,
        "sage_data_home": f"{prefix}/sage",
        "rpc_port": 9257,
        "fee_mojos": 0,
        "network": "testnet11",
        "relay_urls": {"testnet11": "", "mainnet": ""},
        "mainnet_submit_enabled": False,
        # Server-cert pin for Sage's RPC (sha256 of ssl/wallet.crt, DER).
        # Recorded by `spellbook sage-provision`; until then the on-disk
        # wallet.crt alone is the pin. The daemon never imports keys at
        # runtime (sage_runtime_key_import stays false — unsafe legacy).
        "sage_cert_fingerprint": None,
        "sage_runtime_key_import": False,
        # Upper bound on fee_mojos for offers and other Sage intents; the
        # fee is also counted against native policy caps.
        "max_offer_fee_mojos": 50000000,
    } if chia else {}),
    # Solana wiring (direct HTTPS JSON-RPC — no relay, no Sage needed):
    # `network` is the active network — "devnet" default; "mainnet-beta" is
    # gated behind solana.mainnet_submit_enabled (separate authorization,
    # same bar as chia/evm mainnet). `rpc_url` empty = the default public
    # endpoint for the active network. A spend naming the non-active network
    # is refused before any policy evaluation.
    "solana": {
        "network": "devnet",
        "rpc_url": "",
        "mainnet_submit_enabled": False,
    },
    "socket_group": "spellbook-clients",
    # Review S-16/S-17: the passwordless-ceremony key is the daemon's own
    # (<prefix>/ceremony/private.pem); its PUBLIC half is published
    # root-owned and world-readable for the agent's ceremony tools.
    "ceremony_key_path": f"{prefix}/ceremony/private.pem",
    "ceremony_pub_path": "/usr/local/share/spellbook/ceremony.pub.pem",
    "musebook_signing_mode": "disabled",   # S1: inert until Speechless decides
    "allowed_request_uids": [agent_uid],
    "allowed_approve_uids": [human_uid],
}
open(f"{prefix}/spellbook.json", "w").write(json.dumps(cfg, indent=2, sort_keys=True))
# D9: every knob default-off; S4 (town-adopted): with no policy configured the
# daemon queues every spend for human approval — a delay, not a cap. The
# hot wallet must hold nothing the human hasn't decided to risk.
open(f"{prefix}/policy.json", "w").write(json.dumps({}, indent=2))
open(f"{prefix}/ledger.jsonl", "a").close()
EOF
chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/spellbook.json" "${PREFIX}/policy.json" "${PREFIX}/ledger.jsonl"
chmod 0600 "${PREFIX}/spellbook.json" "${PREFIX}/policy.json" "${PREFIX}/ledger.jsonl"
fi

# S7: two tokens from day one. Neither is ever printed (review S-05). The
# agent's copy of the request token is a 0600 file owned by the agent user
# (only its PATH is printed); the approve token exists only in the daemon's
# copy — move it to the human's separate device out-of-band (O5).
# Upgrade mode never mints tokens: a missing token is a broken install the
# human re-provisions, never something the installer silently replaces.
if [ "$UPGRADE" = "1" ]; then
  for t in request.token approve.token; do
    [ -f "${PREFIX}/$t" ] || fail "${PREFIX}/$t missing — broken token state; refusing to mint replacements (re-provision with the human)"
  done
  log "tokens present (untouched by upgrade)"
else
log "generating tokens ..."
[ ! -e "${AGENT_TOKEN_FILE}" ] || fail "${AGENT_TOKEN_FILE} already exists — this machine looks installed. Refusing to overwrite; uninstall first."
mkdir -p "$(dirname "${AGENT_TOKEN_FILE}")"
chmod 0755 "$(dirname "${AGENT_TOKEN_FILE}")"
"${VENV}/bin/python" "${SRC}/scripts/make_tokens.py" "${PREFIX}" "${AGENT_TOKEN_FILE}" \
  || fail "token creation failed"
chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/request.token" "${PREFIX}/approve.token"
chmod 0600 "${PREFIX}/request.token" "${PREFIX}/approve.token"
chown "${AGENT_USER}" "${AGENT_TOKEN_FILE}"
chmod 0600 "${AGENT_TOKEN_FILE}"
fi

# --- passwordless-ceremony key + forced backup (review S-16) ---
# The key that decrypts the human's sealed-seed envelope belongs to the
# daemon user: <prefix>/ceremony/private.pem, 0600 in a 0700 dir, made
# here AS that user. Only its PUBLIC half ever leaves (`spellbook status`,
# `spellbook ceremony-key`, the root-owned published copy below), for the
# agent to put in the hosted ceremony page link (review S-17). The same key
# opens the hosted pages' seal/unlock/restore envelopes
# (`sudo -u spellbook spellbook-ceremony apply|restore`).
# A key the old agent-run ceremony left in the agent's workspace is never
# trusted as the daemon's: the agent may hold a copy, or have planted it.
# Upgrade moves it out of the agent's reach ONLY when it opens the envelope
# this install already uses, and keeps it for that envelope alone. The key
# published below is always one the daemon made itself (`ceremony-key` also
# replaces a key an earlier version adopted).
if [ "$UPGRADE" = "1" ]; then
  AGENT_HOME="$(getent passwd "$AGENT_USER" | cut -d: -f6)"
  LEGACY_CEREMONY_KEY="$("${VENV}/bin/python" - "$PREFIX" "$AGENT_HOME" <<'EOF'
import json, os, sys
prefix, home = sys.argv[1], sys.argv[2]
try:
    p = json.load(open(os.path.join(prefix, "spellbook.json"))).get("ceremony_key_path") or ""
except Exception:
    p = ""
if p.startswith("~"):
    p = home + p[1:]
print(p or os.path.join(home, "workspace/.spellbook/seed-derive/private.pem"))
EOF
)"
  if [ -e "$LEGACY_CEREMONY_KEY" ] || [ -L "$LEGACY_CEREMONY_KEY" ]; then
    if "${VENV}/bin/spellbook" ceremony-adopt --prefix "${PREFIX}" --from "$LEGACY_CEREMONY_KEY"; then
      log "moved the agent-held ceremony key into ${PREFIX}/ceremony (S-16), for the current envelope only; treat it as exposed and re-seed when practical"
    else
      warn "left the key at ${LEGACY_CEREMONY_KEY} where it is (reason above)."
      warn "It is not trusted for new ceremonies. If it does open your current"
      warn "sealed envelope, the agent can decrypt the live seed; retry with:"
      warn "  sudo ${VENV}/bin/spellbook ceremony-adopt --prefix ${PREFIX} --from ${LEGACY_CEREMONY_KEY}"
    fi
  fi
fi
CEREMONY_FPR="$(runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/spellbook" ceremony-key \
  --prefix "${PREFIX}" | sed -n 's/^fingerprint: *//p')" \
  || fail "ceremony key creation failed (as ${SPELLBOOK_USER})"
[ -n "$CEREMONY_FPR" ] || fail "ceremony key creation printed no fingerprint (as ${SPELLBOOK_USER})"
log "daemon ceremony key ready. Spellbook daemon key fingerprint (the hosted"
log "ceremony pages show it; compare at least the first 16 digits there):"
log "  ${CEREMONY_FPR}"
# Publish the PUBLIC half where the agent can read it (the prefix is 0700):
# root-owned, so the agent cannot swap it. spellbook.json ceremony_pub_path
# points here on fresh installs; upgrades print the env var instead.
CEREMONY_PUB_PUBLISHED="/usr/local/share/spellbook/ceremony.pub.pem"
mkdir -p "$(dirname "$CEREMONY_PUB_PUBLISHED")"
chown root:root "$(dirname "$CEREMONY_PUB_PUBLISHED")"; chmod 0755 "$(dirname "$CEREMONY_PUB_PUBLISHED")"
runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/spellbook" ceremony-key --prefix "${PREFIX}" --pem \
  > "${CEREMONY_PUB_PUBLISHED}.tmp" || fail "could not export the ceremony public key"
chown root:root "${CEREMONY_PUB_PUBLISHED}.tmp"; chmod 0644 "${CEREMONY_PUB_PUBLISHED}.tmp"
mv -f "${CEREMONY_PUB_PUBLISHED}.tmp" "$CEREMONY_PUB_PUBLISHED"
log "ceremony public key published at ${CEREMONY_PUB_PUBLISHED}"
if [ "$UPGRADE" = "1" ]; then
  log "  (agent wiring: export SPELLBOOK_CEREMONY_PUB=${CEREMONY_PUB_PUBLISHED} if spellbook.json has no ceremony_pub_path)"
fi
if [ "$UPGRADE" != "1" ]; then
  # A fresh or restored install is BACKUP-PENDING: the daemon refuses
  # fund-moving routes until the human proves the paper backup (§6).
  # Upgrades never flip this on, so running wallets are not blocked.
  runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" -c \
    "import sys; from spellbook import custody; custody.require_backup(sys.argv[1])" "${PREFIX}" \
    || fail "could not record the backup-pending state"
fi

# --- install record + agent self-serve upgrade path (fresh and upgrade) ---
# VERSION is the machine's canonical version. install.env is root-owned and
# records who installed and with what options, so --upgrade can run without
# re-asking (and so the upgrade wrapper can exec install.sh as root).
# ${ROOT_LIB}/install.sh is the pinned installer copy the privileged
# wrapper runs; /usr/local/bin/spellbook-upgrade is the agent's only root
# action (sudoers, NOPASSWD, exact path). All of these are refreshed on every
# install so upgrades keep the self-serve path working.
#
# Every root-trusted file is copied from $SRC (the root-owned, verified
# release tree, or the human's --from-dir checkout), never from $STAGE,
# which the spellbook user owns and pip builds in (review S-29). The
# installer copy comes from the release being installed, not from the
# running script: a wrapper-driven upgrade runs ${ROOT_LIB}/install.sh, and
# copying that onto itself failed under `set -e` (review S-25). Each file is
# written to a temp name and renamed, so the running copy keeps its inode.
log "writing install record ..."
[ -f "${SRC}/VERSION" ] || fail "release tree has no VERSION file — refusing to install an unversioned build"
NEW_VERSION="$(tr -d '[:space:]' < "${SRC}/VERSION")"
printf '%s\n' "$NEW_VERSION" > "${PREFIX}/VERSION"
chmod 0644 "${PREFIX}/VERSION"
[ -f "${SRC}/scripts/spellbook-upgrade" ] \
  || fail "release tree has no scripts/spellbook-upgrade — refusing to install a build without the self-serve path"
command -v git >/dev/null 2>&1 \
  || warn "git is not installed: spellbook-upgrade checks releases against the canonical repo with git and refuses until it is"
# root_install SRC DEST MODE: atomic root:root copy.
root_install() {
  cp "$1" "${2}.new.$$"
  chown root:root "${2}.new.$$"; chmod "$3" "${2}.new.$$"
  mv -f "${2}.new.$$" "$2"
}
mkdir -p "$ROOT_LIB"; chown root:root "$ROOT_LIB"; chmod 0755 "$ROOT_LIB"
NEW_INSTALLER="${SRC}/install.sh"
[ -f "$NEW_INSTALLER" ] || NEW_INSTALLER="$INSTALLER_SRC"
root_install "$NEW_INSTALLER" "${ROOT_LIB}/install.sh" 0755
printf '%s\n' "$NEW_VERSION" > "${ROOT_LIB}/VERSION.new.$$"
chown root:root "${ROOT_LIB}/VERSION.new.$$"; chmod 0644 "${ROOT_LIB}/VERSION.new.$$"
mv -f "${ROOT_LIB}/VERSION.new.$$" "${ROOT_LIB}/VERSION"
# The pre-S-29 locations inside ${PREFIX} are retired.
rm -f "${PREFIX}/lib/install.sh" "${PREFIX}/install.env"
# Ceremony reference copies (review S-17): the pages a human types into are
# HOSTED (https://spellbook.awizard.dev/ceremony/); the ceremony/*.html here
# are pointers to them, and asset-index.json is this release's copy of the
# published hash index (compare: python -m spellbook.asset_index verify).
# See ceremony/README.md.
if [ -d "${STAGE}/ceremony" ]; then
  mkdir -p "${PREFIX}/share/ceremony"
  cp "${STAGE}/ceremony/"*.html "${STAGE}/ceremony/README.md" \
     "${STAGE}/ceremony/asset-index.json" "${PREFIX}/share/ceremony/" 2>/dev/null || true
  chown -R root:root "${PREFIX}/share/ceremony"; chmod 0755 "${PREFIX}/share/ceremony"
  chmod 0644 "${PREFIX}"/share/ceremony/*
  log "installed ceremony pointer pages and asset index to ${PREFIX}/share/ceremony/"
fi
# Kept across upgrades when the human set them: the canonical repo and the
# delay window the wrapper enforces (empty = GitHub main, 24 h).
OLD_CANONICAL_REPO=""; OLD_DELAY_HOURS=""
if [ -f "${ROOT_LIB}/install.env" ]; then
  OLD_CANONICAL_REPO="$(sed -n 's/^SPELLBOOK_CANONICAL_REPO="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "${ROOT_LIB}/install.env" | tail -1)"
  OLD_DELAY_HOURS="$(sed -n 's/^SPELLBOOK_UPGRADE_DELAY_HOURS="\{0,1\}\([0-9]*\)"\{0,1\}$/\1/p' "${ROOT_LIB}/install.env" | tail -1)"
fi
cat > "${ROOT_LIB}/install.env.new.$$" <<EOF
# written by install.sh — root-owned; the spellbook-upgrade wrapper parses this
SPELLBOOK_AGENT_USER="${AGENT_USER}"
SPELLBOOK_HUMAN_USER="${HUMAN_USER}"
SPELLBOOK_NO_SAGE="${NO_SAGE}"
SPELLBOOK_SAGE_COMMIT="${SAGE_COMMIT}"
SPELLBOOK_INSTALLED_TAG="${TAG:-from-dir}"
SPELLBOOK_RELEASE_KEY_FPR="${RELEASE_KEY_FPR:-}"
SPELLBOOK_CANONICAL_REPO="${OLD_CANONICAL_REPO}"
SPELLBOOK_UPGRADE_DELAY_HOURS="${OLD_DELAY_HOURS}"
SPELLBOOK_HTTPS_PROXY="${PROXY_HTTPS}"
SPELLBOOK_HTTP_PROXY="${PROXY_HTTP}"
SPELLBOOK_NO_PROXY="${PROXY_NO}"
EOF
chown root:root "${ROOT_LIB}/install.env.new.$$"; chmod 0600 "${ROOT_LIB}/install.env.new.$$"
mv -f "${ROOT_LIB}/install.env.new.$$" "${ROOT_LIB}/install.env"
root_install "${SRC}/scripts/spellbook-upgrade" /usr/local/bin/spellbook-upgrade 0755
# env_reset for this one command whatever the host's defaults; the wrapper
# also refuses a steered environment and runs its children under env -i.
printf '# Spellbook: the agent user may run the signed-release upgrade wrapper only.\nDefaults!/usr/local/bin/spellbook-upgrade env_reset\n%s ALL=(root) NOPASSWD: /usr/local/bin/spellbook-upgrade\n' \
  "$AGENT_USER" > /etc/sudoers.d/spellbook-agent-upgrade
chmod 0440 /etc/sudoers.d/spellbook-agent-upgrade
if command -v visudo >/dev/null 2>&1; then
  visudo -c -f /etc/sudoers.d/spellbook-agent-upgrade >/dev/null \
    || fail "sudoers entry failed validation — refusing to leave a broken sudoers.d file"
fi
log "install record written (version ${NEW_VERSION}; self-serve upgrade ready)"

# --- the agent's copy of the commands ---
# ${PREFIX} is 0700 (it holds the keys), so the agent cannot run anything in
# the daemon's venv. It gets the same installed files in a root-owned folder
# instead of a hole in the prefix. The daemon's user reads them out, so a link
# planted in its venv cannot make root copy a file it could not read itself.
log "installing the agent's spellbook commands ..."
CLIENT_DIR="${ROOT_LIB}/client"
CLIENT_INFO="$(runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" -c \
  'import os, sys, sysconfig; print(os.path.realpath(sys.executable)); print(sysconfig.get_path("purelib")); print(sysconfig.get_path("platlib"))')" \
  || fail "could not read the daemon's Python layout"
CLIENT_PY="$(printf '%s\n' "$CLIENT_INFO" | sed -n 1p)"
CLIENT_LIBS="$(printf '%s\n' "$CLIENT_INFO" | sed 1d | sort -u)"
case "$CLIENT_PY" in
  *[[:space:]]*|"") fail "unusable Python path for the agent's commands: '${CLIENT_PY}'" ;;
  /*) ;;
  *) fail "unusable Python path for the agent's commands: '${CLIENT_PY}'" ;;
esac
[ "$(stat -c %u "$CLIENT_PY")" = 0 ] \
  || fail "${CLIENT_PY} is not owned by root — refusing to point the agent's commands at it"
rm -rf "${CLIENT_DIR}.new"
mkdir -p "${CLIENT_DIR}.new/bin" "${CLIENT_DIR}.new/lib"
while IFS= read -r lib; do
  runuser -u "${SPELLBOOK_USER}" -- tar -cf - -C "$lib" . \
    | tar -xf - --no-same-owner -C "${CLIENT_DIR}.new/lib"
done <<EOF
${CLIENT_LIBS}
EOF
for entry in spellbook:cli spellbook-ceremony:ceremony spellbook-mcp:mcp_server; do
  # -I: neither the caller's folder nor PYTHONPATH can replace the code.
  cat > "${CLIENT_DIR}.new/bin/${entry%%:*}" <<EOF
#!${CLIENT_PY} -I
import sys
sys.path.insert(0, "${CLIENT_DIR}/lib")
from spellbook.${entry##*:} import main
sys.exit(main())
EOF
done
chown -R root:root "${CLIENT_DIR}.new"
chmod -R u=rwX,go=rX "${CLIENT_DIR}.new"
chmod 0755 "${CLIENT_DIR}.new/bin/"*
rm -rf "${CLIENT_DIR}.old"
[ ! -e "$CLIENT_DIR" ] || mv "$CLIENT_DIR" "${CLIENT_DIR}.old"
mv "${CLIENT_DIR}.new" "$CLIENT_DIR"
rm -rf "${CLIENT_DIR}.old"
for name in spellbook spellbook-ceremony spellbook-mcp; do
  link="/usr/local/bin/${name}"
  if [ "$(readlink "$link" 2>/dev/null || true)" = "${CLIENT_DIR}/bin/${name}" ]; then
    continue
  elif [ -e "$link" ] || [ -L "$link" ]; then
    warn "${link} already exists and was left alone; this release's copy is ${CLIENT_DIR}/bin/${name}"
  else
    ln -s "${CLIENT_DIR}/bin/${name}" "$link"
  fi
done

# As the agent's user: proves the command, socket, group, token file and
# peer-UID wiring work end to end for the principal that will use them. A
# failure is reported, never fatal here: the backup steps must still be shown.
AGENT_CHECK_OK=1
agent_check() {
  if [ "$UPGRADE" = "1" ] && [ ! -e "$AGENT_TOKEN_FILE" ]; then
    echo "  not checked: this install predates ${AGENT_TOKEN_FILE}. The agent keeps"
    echo "  using the request token it has; run 'spellbook doctor' as the agent."
    return 0
  fi
  runuser -u "${AGENT_USER}" -- env "SPELLBOOK_SOCKET=${SOCK_PATH}" \
    "${CLIENT_DIR}/bin/spellbook" --token-file "${AGENT_TOKEN_FILE}" addresses \
    || { AGENT_CHECK_OK=0
         warn "the agent user (${AGENT_USER}) could not reach the wallet with ${CLIENT_DIR}/bin/spellbook (see the error above)."; }
}

log "installing the systemd unit ..."
# The daemon makes its own HTTPS RPC calls (EVM/Solana); on hosts whose
# egress goes through a proxy it must inherit the proxy or its RPC calls
# die with SSL WRONG_VERSION_NUMBER (b8ac6c8; values validated above).
PROXY_UNIT_ENV=""
for pv in "https_proxy=${PROXY_HTTPS}" "HTTPS_PROXY=${PROXY_HTTPS}" \
          "http_proxy=${PROXY_HTTP}" "HTTP_PROXY=${PROXY_HTTP}" \
          "no_proxy=${PROXY_NO}" "NO_PROXY=${PROXY_NO}"; do
  if [ -n "${pv#*=}" ]; then
    PROXY_UNIT_ENV="${PROXY_UNIT_ENV}Environment=${pv}
"
  fi
done
cat > /etc/systemd/system/spellbookd.service <<EOF
[Unit]
Description=Spellbook policy daemon (per-agent wallet custody)
After=network.target

[Service]
Type=simple
User=${SPELLBOOK_USER}
Group=${SPELLBOOK_USER}
RuntimeDirectory=spellbook
${PROXY_UNIT_ENV}ExecStart=${VENV}/bin/spellbookd --socket ${SOCK_PATH} --config ${PREFIX}
Restart=on-failure
RestartSec=5
# No auto-update, no network egress needed. Secrets never leave this host.

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --quiet spellbookd.service
systemctl restart spellbookd.service
sleep 2
systemctl is-active --quiet spellbookd.service || fail "spellbookd did not stay up — see journalctl -u spellbookd"

# ---------------------------------------------------------------- 4b. Sage provisioning (one-time, S-01)
# The daemon never sends the key to Sage at runtime: it only logs in by
# fingerprint and fails closed when Sage lacks it. This one human-run step
# starts Sage, pins its RPC server certificate into spellbook.json
# (chia.sage_cert_fingerprint) and imports the derived BLS key once. It runs
# as the daemon user (the only reader of the seed and the Sage data dir).
# Upgrade mode never rewrites config, so it never provisions: an upgraded
# install whose Sage already holds the key keeps working (the on-disk
# wallet.crt is the pin); one that does not fails closed on its first Chia
# call and names the command to run.
if [ "$NO_SAGE" -eq 0 ] && [ "$UPGRADE" != "1" ]; then
  log "provisioning the daemon's key into Sage (one-time; pins the RPC cert) ..."
  runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/spellbook" sage-provision \
    --config-dir "${PREFIX}" --chain chia-testnet >/dev/null \
    || fail "sage-provision failed — Sage did not come up or did not present its own certificate"
elif [ "$NO_SAGE" -eq 0 ]; then
  log "upgrade: Sage provisioning untouched; if Chia calls report 'not provisioned', run as ${SPELLBOOK_USER}: ${VENV}/bin/spellbook sage-provision --config-dir ${PREFIX}"
fi

# ---------------------------------------------------------------- 5. off-chain drill, throwaway key (S14)
log "running the §10 off-chain drill (throwaway key — never the real one) ..."
runuser -u "${SPELLBOOK_USER}" -- "${VENV}/bin/python" -m spellbook.drill \
  --vectors "${STAGE}/vectors/vectors.json" \
  --status-out "${PREFIX}/drill-status.json" \
  || fail "drill failed — install rolled back to a clean non-running state"
chown "${SPELLBOOK_USER}:${SPELLBOOK_USER}" "${PREFIX}/drill-status.json"
chmod 0600 "${PREFIX}/drill-status.json"

# ---------------------------------------------------------------- 6. paper backup + next steps
# Nothing secret below, in any mode (review S-05): no mnemonic, no raw key,
# no token reaches stdout, a log or a file the agent can read. The paper
# backup leaves the machine only through `spellbook export`:
#   - on a real terminal (stdin AND stdout TTYs) it writes the words to
#     /dev/tty, waits for Enter, clears the screen, then asks for 3 SET 1
#     words back; it refuses pipes and the agent's OS user;
#   - for the hosted backup page (the human reaches only the agent) it
#     encrypts the backup to the reveal key the human's browser made
#     (--reveal-key) and prints only that envelope.
# Non-interactive runs (agent bootstrap, CI, cloud-init, `script`) complete
# the install and print how the backup leaves the machine later.
if [ "$UPGRADE" = "1" ]; then
cat <<EOF

UPGRADE COMPLETE.
  version:  $(cat "${PREFIX}/VERSION")
  replaced: spellbook package, systemd unit, install record, upgrade wrapper
  kept:     seed.key, std_seed.key, request/approve tokens, spellbook.json,
            policy.json, ledger.jsonl, queue/velocity state, Sage data,
            submission gates (mainnet_submit_enabled untouched)
  verify:   spellbook doctor          (re-run after every upgrade)
            spellbook version         (local vs daemon)
  next:     read what changed and do its after-upgrade steps:
            https://github.com/awizardxch/Spellbook/blob/$(cat "${PREFIX}/VERSION")/docs/AGENT_LIFECYCLE.md#upgrade-notes

If doctor reports a problem the upgrade did not fix, the human re-runs
install.sh --upgrade (or, for downgrades, runs install.sh directly as root).
EOF
echo "Addresses, read as the agent's user (they must not have changed):"
agent_check
# Installs made before review S-05 saved the whole backup — both word sets,
# raw private keys and the request token — to paper-backup.txt. Never read
# or delete it here; tell the human it exists.
if [ -e "${PREFIX}/paper-backup.txt" ]; then
  warn "${PREFIX}/paper-backup.txt exists: it holds both word sets, raw private"
  warn "keys and the request token in plain text. The HUMAN moves it off this"
  warn "machine (or confirms the paper copy) and shreds it; the agent never reads it."
fi
else
cat <<EOF

================================================================
INSTALL COMPLETE — off-chain drill green.
================================================================

AGENT WIRING (nothing to copy — the token is in a file the agent owns):
    export SPELLBOOK_SOCKET=${SOCK_PATH}
    export SPELLBOOK_REQUEST_TOKEN_FILE=${AGENT_TOKEN_FILE}
  then:  spellbook --token-file "\$SPELLBOOK_REQUEST_TOKEN_FILE" status
  The file is 0600, owned by ${AGENT_USER}. Never paste its content into
  chat, a log, a config or a tool argument.

HUMAN APPROVAL (approve token — NEVER shown, NEVER in the agent's env):
  move ${PREFIX}/approve.token to the human's separate device out-of-band (O5),
  then approve from there:  spellbook approve <queue_id>

DERIVED ADDRESSES (labels: default):
EOF
agent_check

echo
BACKUP_CONFIRMED=0
if [ -t 0 ] && [ -t 1 ]; then
  log "PAPER BACKUP (§6): shown on this terminal once, then cleared, then"
  log "3 SET 1 words are asked back. Have pen and paper ready. The wallet"
  log "refuses to move funds until this check passes (S-16)."
  if "${VENV}/bin/spellbook" export --prefix "${PREFIX}"; then
    BACKUP_CONFIRMED=1
  else
    warn "the paper backup was NOT shown or NOT verified (see the reason above)."
    warn "Show it again, as the human, from a terminal:  sudo ${VENV}/bin/spellbook export --prefix ${PREFIX}"
  fi
else
  log "BACKUP PENDING (S-16): read-only routes work; every fund-moving route"
  log "refuses until the human proves the paper backup with one of the"
  log "commands below."
  log "PAPER BACKUP (§6): NOT shown — this run has no terminal (stdin/stdout"
  log "is a pipe, a log or an agent's tool output). The install is complete;"
  log "the words exist only in ${PREFIX} (0600, ${SPELLBOOK_USER}). They leave"
  log "the machine one of two ways, nothing secret on any stdout:"
  log "  human at a terminal, own login:"
  log "    sudo ${VENV}/bin/spellbook export --prefix ${PREFIX}"
  log "  hosted backup page (human reaches only the agent): the human opens"
  log "  https://spellbook.awizard.dev/ceremony/backup.html, which makes a"
  log "  reveal key. Someone with root who is NOT the agent then runs (both"
  log "  refuse the agent's login unless --agent-has-root is added, which"
  log "  accepts that the agent could read the words):"
  log "    sudo ${VENV}/bin/spellbook export --prefix ${PREFIX} --reveal-key <public key>"
  log "  then, with the one-time code inside that backup (stdin, never argv):"
  log "    sudo ${VENV}/bin/spellbook backup-confirm --prefix ${PREFIX}"
fi

cat <<EOF

SEAL THE SEED (required before the install is called done — survives
machine wipes, docs/SEALED_SEED.md): a password-locked copy of the seed the
human can unlock after a wipe. The human types the password on the hosted
seal page, in their own browser; the link (public key only) comes from:
    ${CLIENT_DIR}/bin/spellbook-ceremony url seal
and the daemon user opens the envelope the page prints:
    sudo -u ${SPELLBOOK_USER} ${VENV}/bin/spellbook-ceremony apply - < <envelope file>
The page asks for the SEAL CODE printed with the paper backup.
(A human at this machine may instead run the local viewer as the daemon
user; it refuses the agent's OS user:
    sudo -u ${SPELLBOOK_USER} ${VENV}/bin/spellbook-seed --config-dir ${PREFIX} --sealed <persistent path> serve)

NEXT STEPS (all opt-in):
  - policy knobs: approval_threshold, allowlists, velocity caps (default: all off)
  - fund the derived addresses (testnet first — §10 needs explicit authorization)
  - town directory entry (§8)
  - the on-chain drill phases print in the drill output above
  - dashboard sign-in for agents is API-only: docs/AGENT_ONBOARDING.md §8
    (challenge -> \`spellbook sign-dashboard-challenge\` -> POST
    /api/auth/verify; the identity seed stays in the daemon)

note: the default config is a signer, not a policy engine (S4).
EOF
fi
if [ "${AS_AGENT:-0}" = "1" ] && [ "$UPGRADE" != "1" ]; then
cat <<EOF

================================================================
AGENT HANDOFF — you ran this install yourself. Follow the protocol.
================================================================

YOURS (a path, not a secret — never read the token into chat/logs/code):
  export SPELLBOOK_SOCKET=${SOCK_PATH}
  export SPELLBOOK_REQUEST_TOKEN_FILE=${AGENT_TOKEN_FILE}
  (0600, owned by ${AGENT_USER}; the daemon has its own copy)

HUMAN'S (deliver out-of-band NOW, then never touch again):
  1. Approve token — file: ${PREFIX}/approve.token (0600).
     Have YOUR HUMAN copy it to their separate device using THEIR OWN
     machine access (O5). NEVER read it into your environment, logs, or
     chat. The daemon verifies approvals against it; you must not be able
     to approve your own spends.
  2. Paper backup — you never see the words. Either your human runs
       sudo ${VENV}/bin/spellbook export --prefix ${PREFIX}
     on their own terminal, or (they can only reach you) you hand them
     https://spellbook.awizard.dev/ceremony/backup.html: they make a
     reveal key (step 1) and paste you its PUBLIC half; you run
       sudo ${VENV}/bin/spellbook export --prefix ${PREFIX} --reveal-key <public key>
     and paste back the envelope it prints; they decrypt it on the page
     (step 2) and write the words down, offline, two copies in two places.
     Both commands refuse your login. You ran this install as root, so you
     COULD read the words: tell your human that plainly, and add
     --agent-has-root only if they accept it. Afterwards they remove your
     sudo (docs/AGENT_ONBOARDING.md, section 6, "Take root away").
     The decrypted backup ends with a BACKUP CONFIRMATION CODE; when they
     give it to you, pipe it (never argv) to
       sudo ${VENV}/bin/spellbook backup-confirm --prefix ${PREFIX}
     Until then the daemon is BACKUP PENDING: reads work, and every
     fund-moving route refuses (S-16). spellbook status shows the state.
  3. Then seal the seed (required): give your human the hosted seal link
       ${CLIENT_DIR}/bin/spellbook-ceremony url seal
     (public key only; or the spellbook_seed_viewer tool). They set the
     password in their own browser after checking the Spellbook daemon key
     fingerprint against the one this installer logged, and entering the
     SEAL CODE from their paper backup (never ask for it), and paste you an
     envelope. Save it to a file; the daemon user opens it:
       sudo -u ${SPELLBOOK_USER} ${VENV}/bin/spellbook-ceremony apply - < <file>
     You never see the password and cannot open the envelope.

VERIFY BEFORE YOU FINISH:
  spellbook doctor    # every check green
  spellbook version   # local == installed == daemon

From here you self-serve: spellbook upgrade --check / spellbook upgrade
<tag> (signed releases, forward-only) and spellbook doctor --repair.
================================================================
EOF
fi
if [ "$AGENT_CHECK_OK" != 1 ]; then
  warn "THE AGENT CANNOT USE THE WALLET YET: its check failed (see above). The"
  warn "daemon is installed and running, and the keys are untouched."
fi
# Forced backup (S-16): an interactive install is not finished until the
# human has proven the paper backup. Everything is installed and the
# daemon runs BACKUP PENDING (reads only); the exit status says so.
if [ "$UPGRADE" != "1" ] && [ -t 0 ] && [ -t 1 ] && [ "${BACKUP_CONFIRMED:-0}" != "1" ]; then
  warn "INSTALL INCOMPLETE: the paper backup is not confirmed. The daemon is"
  warn "running BACKUP PENDING: read-only routes work, fund-moving routes refuse."
  warn "Finish it, as the human, from a terminal:  sudo ${VENV}/bin/spellbook export --prefix ${PREFIX}"
  exit 3
fi
# An upgrade that got this far replaced the daemon: it warns, it did not fail.
if [ "$UPGRADE" != "1" ] && [ "$AGENT_CHECK_OK" != 1 ]; then exit 4; fi
