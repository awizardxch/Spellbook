"""install.sh --upgrade checks the existing settings with the new code before
it replaces the daemon. Runs that block of the real script, with stand-ins
for runuser and the logging helpers."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
pytestmark = pytest.mark.skipif(os.name == "nt", reason="bash, POSIX modes")


def _script():
    with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
        return f.read()


def _run(tmp_path, policy, upgrade="1", stage=ROOT):
    p = tmp_path / "prefix"
    p.mkdir()
    for name, doc in (("spellbook.json", {}), ("policy.json", policy)):
        (p / name).write_text(json.dumps(doc))
        (p / name).chmod(0o600)
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    py = tmp_path / "venv" / "bin" / "python"
    py.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    py.chmod(0o755)
    sh = _script()
    a = sh.index("# Upgrade preflight:")
    block = sh[a:sh.index('log "installing the spellbook package ..."', a)]
    r = subprocess.run(["bash", "-c", f"""set -euo pipefail
log() {{ :; }}; warn() {{ echo "WARN $*"; }}; fail() {{ echo "FAIL $*"; exit 1; }}
runuser() {{ shift 3; "$@"; }}
UPGRADE={upgrade} SPELLBOOK_USER=x STAGE='{stage}' VENV='{tmp_path}/venv' PREFIX='{p}'
{block}
echo REPLACED"""], capture_output=True, text=True, timeout=60)
    return r.returncode, r.stdout + r.stderr


@pytest.mark.parametrize("policy", [
    {}, {"auto_approve_below": {"evm-4663:native": 1},
         "daily_velocity_cap": {"evm-4663:native": 5}}])
def test_good_settings_go_on(tmp_path, policy):
    assert _run(tmp_path, policy) == (0, "REPLACED\n")


@pytest.mark.parametrize("policy,word", [
    ({"daily_velocty_cap": {}}, "daily_velocty_cap"),
    ({"per_spend_cap": {"evm-4663:native": -1}}, "per_spend_cap"),
    ([], "policy.json")])
def test_settings_the_new_version_refuses_stop_the_upgrade(
        tmp_path, policy, word):
    rc, out = _run(tmp_path, policy)
    assert rc == 1 and "FAIL" in out and word in out
    assert "was not replaced" in out and "REPLACED" not in out
    assert "Traceback" not in out


def test_auto_approve_without_a_daily_cap_is_named(tmp_path):
    rc, out = _run(tmp_path, {"auto_approve_below": {"evm-4663:native": 1}})
    assert rc == 0 and "WARN" in out and "evm-4663:native" in out


def test_a_broken_install_can_still_be_repaired(tmp_path):
    pkg = tmp_path / "stage" / "src" / "spellbook"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("import no_such_module\n")
    rc, out = _run(tmp_path, {}, stage=tmp_path / "stage")
    assert rc == 0 and "not checked" in out and "REPLACED" in out


def test_a_fresh_install_skips_the_check(tmp_path):
    assert _run(tmp_path, {"nonsense": 1}, upgrade="0") == (0, "REPLACED\n")


def test_the_check_runs_before_the_daemon_is_replaced():
    sh = _script()
    at = sh.index("# Upgrade preflight:")
    assert at < sh.index('"${VENV}/bin/pip" install')
    assert at < sh.index("systemctl restart spellbookd")


def test_the_versions_agree():
    with open(os.path.join(ROOT, "VERSION")) as f:
        v = f.read().strip()
    for path, text in (("pyproject.toml", f'version = "{v}"'),
                       ("src/spellbook/__init__.py", f'__version__ = "{v}"'),
                       ("README.md", f"install.sh {v} "),
                       ("docs/AGENT_LIFECYCLE.md", f"### {v}: ")):
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            assert text in f.read(), path
