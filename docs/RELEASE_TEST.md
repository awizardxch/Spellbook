# Upgrade test before a release

Run this on a spare Linux machine (Ubuntu, x86_64, systemd) that you can
throw away. Never on a machine with a wallet you use. It needs `sudo` and
two ordinary users (one plays the agent). Use testnet only.

`OLD` is a checkout of an earlier release. `NEW` is a checkout of the commit
you intend to tag. Run the whole test once for each release still in use:
0.3.2, 0.3.4 and 0.3.5 today. The commands below show 0.3.2.

## 1. Install the old release

```bash
sudo useradd -m testagent
sudo SPELLBOOK_RELEASE_KEY_FPR=7DEA43CA62DF3F8FB041C1551FCF79089E54DC35 \
  bash OLD/install.sh 0.3.2 --agent-user testagent --human-user "$USER"
```

Write down what must survive:

```bash
sudo sh -c 'cd /opt/spellbook && sha256sum seed.key std_seed.key request.token approve.token spellbook.json policy.json'
```

Also note the addresses the installer printed.

Releases up to 0.3.5 end this step with `Permission denied` on
`/opt/spellbook/venv/bin/spellbook`. The install itself is complete. On a
second machine, install `NEW` the same way (`--from-dir NEW`):

- [ ] It prints the agent's addresses, then the paper backup steps.
- [ ] As the agent, `spellbook doctor` runs and `ls /opt/spellbook` is refused.

## 2. An upgrade that must be refused

Put a misspelled setting in `policy.json`, then upgrade:

```bash
echo '{"daily_velocty_cap": {}}' | sudo tee /opt/spellbook/policy.json
sudo bash NEW/install.sh --from-dir NEW --upgrade
```

- [ ] It stops, names `daily_velocty_cap`, and says the installed daemon was
      not replaced.
- [ ] `systemctl is-active spellbookd` says `active`, and
      `sudo cat /opt/spellbook/VERSION` is still 0.3.2.

Put `{}` back.

## 3. The upgrade

```bash
sudo bash NEW/install.sh --from-dir NEW --upgrade
```

- [ ] It ends with `UPGRADE COMPLETE` and the new version.
- [ ] The checksums and addresses from step 1 are unchanged.
- [ ] As the agent, `spellbook doctor` is green and `spellbook version` shows
      one version everywhere.
- [ ] `journalctl -u spellbookd` has no errors.

## 4. Backup and seal

- [ ] `sudo spellbook export` in your own terminal shows the words and a SEAL
      CODE, and accepts three words back.
- [ ] As the agent with sudo, `spellbook export --reveal-key x` is refused.
- [ ] On the seal page, a wrong SEAL CODE gives an envelope that
      `spellbook-ceremony apply` refuses. The right one seals.
- [ ] Unlock works after moving the seed files aside.

## 5. Payments (testnet funds)

- [ ] A small EVM testnet payment queues. Its card shows recipient, amount
      and the most the fee can be. It confirms after approval.
- [ ] With a payment queued, set `per_spend_cap` below its amount and restart
      the daemon. Approving it is refused and nothing is sent.
- [ ] A Chia testnet payment confirms.

## 6. After publishing

The signed path can only be tested once the release exists. Do it right away,
on a second spare machine still on the old release. The 24 h delay window and
`releases/YANKED` hold back only the self-upgrade command: anyone who runs
`install.sh` directly gets the release at once.

- [ ] `sudo bash install.sh --upgrade X.Y.Z` with the published installer
      completes.
- [ ] `sudo spellbook-upgrade X.Y.Z` then answers `NOT YET`, not `REFUSED`.

If anything fails, take down the GitHub release and add `X.Y.Z <reason>` to
`releases/YANKED` on `main` before the window ends.
