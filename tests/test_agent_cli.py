"""The agent's own copy of the commands (install.sh): runnable without opening
the 0700 prefix, and a failing agent check never hides the backup steps.

The blocks are cut out of install.sh and run by bash with stand-ins for
runuser, chown and the logging helpers, against a temporary folder."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _script():
    with open(os.path.join(ROOT, "install.sh"), encoding="utf-8") as f:
        return f.read()


def _install(tmp_path, then="", upgrade="0", token=True):
    """Run the block, with a one-file spellbook package as the daemon's venv."""
    lib = tmp_path / "venv-lib"
    (lib / "spellbook").mkdir(parents=True)
    (lib / "spellbook" / "__init__.py").write_text("")
    for mod in ("cli", "ceremony", "mcp_server"):
        (lib / "spellbook" / f"{mod}.py").write_text(
            f"import sys, colorsys\ndef main():\n    print('{mod}', *sys.argv[1:])\n")
    vbin = tmp_path / "venv" / "bin"
    vbin.mkdir(parents=True)
    real = os.path.realpath(sys.executable)
    (vbin / "python").write_text(f"#!/bin/sh\nprintf '%s\\n' '{real}' '{lib}' '{lib}'\n")
    (vbin / "python").chmod(0o755)
    (tmp_path / "bin").mkdir(exist_ok=True)
    if token:
        (tmp_path / "request.token").write_text("t")
    sh = _script()
    a = sh.index("# --- the agent's copy of the commands ---")
    block = sh[a:sh.index('log "installing the systemd unit ..."', a)]
    block = block.replace("/usr/local/bin/", f"{tmp_path}/bin/")
    assert "/usr/local/" not in block
    return subprocess.run(["bash", "-c", f"""set -euo pipefail
log() {{ :; }}; warn() {{ echo "WARN $*"; }}; fail() {{ echo "FAIL $*"; exit 1; }}
runuser() {{ shift 3; "$@"; }}
chown() {{ :; }}
stat() {{ echo 0; }}
ROOT_LIB="{tmp_path}/root"; VENV="{tmp_path}/venv"; SPELLBOOK_USER=x; AGENT_USER=agent
SOCK_PATH=/none; AGENT_TOKEN_FILE="{tmp_path}/request.token"; UPGRADE={upgrade}
{block}
{then}"""], capture_output=True, text=True, timeout=60)


def test_the_agent_gets_a_command_outside_the_prefix(tmp_path):
    r = _install(tmp_path, "agent_check; echo ok=$AGENT_CHECK_OK")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "cli --token-file" in r.stdout and "ok=1" in r.stdout
    cmd = tmp_path / "bin" / "spellbook"
    assert os.path.realpath(cmd).startswith(str(tmp_path / "root" / "client"))
    # Nothing in the caller's folder or environment replaces the code.
    evil = tmp_path / "evil" / "spellbook"
    evil.mkdir(parents=True)
    for planted in (evil / "__init__.py", evil.parent / "colorsys.py"):
        planted.write_text("print('HIJACK')")
    out = subprocess.run([str(cmd), "hi"], capture_output=True, text=True,
                         cwd=evil.parent, env={"PYTHONPATH": str(evil.parent)})
    assert out.stdout == "cli hi\n", out.stdout + out.stderr
    for root, _, names in os.walk(tmp_path / "root"):
        for name in names:
            assert os.stat(os.path.join(root, name)).st_mode & 0o022 == 0


def test_an_existing_command_is_left_alone(tmp_path):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "spellbook").write_text("mine")
    r = _install(tmp_path)
    assert r.returncode == 0 and "already exists and was left alone" in r.stdout
    assert (tmp_path / "bin" / "spellbook").read_text() == "mine"


def test_a_failed_agent_check_does_not_stop_the_installer(tmp_path):
    r = _install(tmp_path, 'rm -rf "$CLIENT_DIR"; agent_check; '
                           "echo BACKUP-STEP ok=$AGENT_CHECK_OK")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "could not reach the wallet" in r.stdout
    assert "BACKUP-STEP ok=0" in r.stdout
    sh = _script()
    assert sh.index("DERIVED ADDRESSES") < sh.index("PAPER BACKUP (") \
        < sh.index('[ "$AGENT_CHECK_OK" != 1 ]; then exit 4')


def test_an_old_install_without_a_token_file_is_told_so(tmp_path):
    r = _install(tmp_path, "agent_check; echo ok=$AGENT_CHECK_OK",
                 upgrade="1", token=False)
    assert "predates" in r.stdout and "ok=1" in r.stdout and "WARN" not in r.stdout


def test_the_agent_never_runs_a_command_inside_the_prefix():
    sh = _script()
    assert 'chmod 0700 "${PREFIX}"' in sh
    for part in sh.split('runuser -u "${AGENT_USER}"')[1:]:
        assert "${VENV}" not in part[:200] and "${PREFIX}" not in part[:200]
