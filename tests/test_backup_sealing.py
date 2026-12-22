"""Who made a seal envelope, where root writes the sealed file, and which
login may read the backup."""
import json
import os
import re

import pytest
from Crypto.PublicKey import RSA

from spellbook import agent_tools, ceremony, custody, export, sealed

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX files")
SEED = bytes(range(32))
CODE = custody.seal_code(SEED)
PW = "ab12AB!@cd34CD-seal"
AGENT = 4242


@pytest.fixture(scope="module")
def key(tmp_path_factory):
    k, p = RSA.generate(2048), tmp_path_factory.mktemp("k") / "private.pem"
    p.write_bytes(k.export_key())
    p.chmod(0o600)
    return str(p), k.publickey().export_key(format="DER")


@pytest.fixture
def prefix(tmp_path, monkeypatch):
    d = tmp_path / "prefix"
    d.mkdir(mode=0o700)
    (d / "seed.key").write_text(SEED.hex())
    (d / "seed.key").chmod(0o600)
    (d / "spellbook.json").write_text(json.dumps(
        {"seed_path": str(d / "seed.key"), "allowed_request_uids": [AGENT]}))
    monkeypatch.setenv("SPELLBOOK_CONFIG_DIR", str(d))
    monkeypatch.delenv("SPELLBOOK_SEALED_PATH", raising=False)
    monkeypatch.delenv("SUDO_UID", raising=False)
    return d


# -- the seal code ----------------------------------------------------------

def _apply(key, path, payload, **kw):
    return ceremony.apply_password(
        ceremony.seal_envelope("seal", payload, key[1]), key[0],
        sealed_path=str(path), n=2 ** 10, **kw)


@pytest.mark.parametrize("code", [
    None, "", 7, ["x"], "SEAL-AAAA-AAAA-AAAA-AAAA", CODE[:-1],
    custody.seal_code(bytes(32))])
def test_an_envelope_the_human_did_not_make_seals_nothing(
        prefix, key, tmp_path, code):
    path = tmp_path / "s" / "seed.sealed"
    with pytest.raises(ceremony.CeremonyError, match="SEAL- code") as e:
        _apply(key, path, {"password": PW, "code": code})
    assert not path.exists() and CODE not in str(e.value)


def test_a_swapped_envelope_cannot_replace_a_seal(prefix, key, tmp_path):
    path = tmp_path / "s" / "seed.sealed"
    _apply(key, path, {"password": PW, "code": CODE.lower().replace("-", " ")})
    before = path.read_bytes()
    with pytest.raises(ceremony.CeremonyError):
        _apply(key, path, {"password": PW + "agent"}, replace=True)
    assert path.read_bytes() == before
    assert sealed.open_bytes(json.loads(before), PW)[0] == SEED


def test_the_code_is_stable_distinct_and_only_in_the_backup(prefix, capsys):
    assert re.fullmatch(r"SEAL(-[A-HJKMNP-TV-Z2-9]{4}){4}", CODE)
    assert CODE == custody.seal_code(SEED) != custody.seal_code(bytes(32))
    text = export.paper_backup_text(SEED, None, False, seal_code=CODE,
                                    confirm_code="AAAA-BBBB")
    assert f"SEAL CODE:  {CODE}" in text and "Never give it" in text
    k = RSA.generate(2048)
    import base64
    pub = base64.b64encode(k.publickey().export_key(format="DER")).decode()
    assert export.run_export(str(prefix), reveal_key=pub) == 0
    out = capsys.readouterr()
    assert CODE not in out.out + out.err
    assert CODE not in json.dumps(sealed.status())


# -- writing as root --------------------------------------------------------

@pytest.fixture
def as_root(monkeypatch):
    """Root as far as sealed.py can tell; records who gets each file."""
    given = []
    monkeypatch.setattr(sealed.os, "geteuid", lambda: 0)
    monkeypatch.setattr(sealed.os, "fchown", lambda fd, u, g: given.append(
        (os.readlink(f"/proc/self/fd/{fd}"), u, g)))
    return given


def _daemon(monkeypatch, uid, gid=-5):
    monkeypatch.setattr(sealed, "_daemon_ids", lambda c: (uid, gid))


def test_root_refuses_a_directory_the_agent_owns(
        prefix, tmp_path, as_root, monkeypatch):
    _daemon(monkeypatch, os.getuid() + 1)
    d = tmp_path / "workspace"
    d.mkdir(mode=0o700)
    for path in (d / "seed.sealed", d / "new" / "deep" / "seed.sealed"):
        with pytest.raises(sealed.SealError, match="another OS user"):
            sealed.seal(PW, path=str(path), n=2 ** 10)
    assert list(d.iterdir()) == [] and as_root == []


@pytest.mark.parametrize("mode", [0o707, 0o770])
def test_root_refuses_a_directory_others_can_write(
        prefix, tmp_path, as_root, monkeypatch, mode):
    _daemon(monkeypatch, os.getuid())
    d = tmp_path / "shared"
    d.mkdir()
    d.chmod(mode)
    with pytest.raises(sealed.SealError, match="another OS user"):
        sealed.seal(PW, path=str(d / "seed.sealed"), n=2 ** 10)


def test_root_refuses_a_linked_directory(
        prefix, tmp_path, as_root, monkeypatch):
    _daemon(monkeypatch, os.getuid())
    (tmp_path / "real").mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(sealed.SealError, match="link"):
        sealed.seal(PW, path=str(tmp_path / "link" / "seed.sealed"), n=2 ** 10)
    assert list((tmp_path / "real").iterdir()) == []


def test_root_gives_files_to_the_daemon_user_by_descriptor(
        prefix, tmp_path, as_root, monkeypatch):
    uid = os.getuid()
    _daemon(monkeypatch, uid, 77)
    monkeypatch.setattr(sealed.os, "chown", lambda *a, **k: pytest.fail("by path"))
    d = tmp_path / "keep"
    d.mkdir(mode=0o700)
    p = d / "seed.sealed"
    sealed.seal(PW, path=str(p), n=2 ** 10)
    assert p.stat().st_mode & 0o777 == 0o600
    (prefix / "seed.key").unlink()
    sealed.unlock(PW, path=str(p))
    assert bytes.fromhex((prefix / "seed.key").read_text()) == SEED
    assert [(u, g) for _, u, g in as_root] == [(uid, 77)] * 2
    assert all(str(tmp_path) in f for f, _, _ in as_root)
    assert os.listdir(d) == ["seed.sealed"]


def test_a_planted_link_is_replaced_not_followed(prefix, tmp_path):
    victim = tmp_path / "victim"
    victim.write_text("keep")
    d = tmp_path / "s"
    d.mkdir()
    (d / "seed.sealed").symlink_to(victim)
    sealed.write_sealed({"a": 1}, str(d / "seed.sealed"), replace=True)
    assert victim.read_text() == "keep"
    assert not (d / "seed.sealed").is_symlink()
    (d / "seed.key").symlink_to(tmp_path / "nowhere")
    with pytest.raises(FileExistsError):
        sealed._write_private(str(d / "seed.key"), "x")
    assert not (tmp_path / "nowhere").exists()


# -- the agent's login ------------------------------------------------------

def test_the_agents_login_cannot_take_the_backup_by_default(
        prefix, monkeypatch, capsys):
    monkeypatch.setenv("SUDO_UID", str(AGENT))
    p = str(prefix)
    assert export.run_export(p, reveal_key="x") == export.EXIT_REFUSED
    assert export.run_backup_confirm(p, "x") == export.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and out.err.count("--agent-has-root") == 2
    assert not (prefix / "backup.json").exists()
    # accepted explicitly, or another login: past the guard
    assert export.run_export(p, reveal_key="x", agent_has_root=True) == 2
    assert export.run_backup_confirm(p, "x", agent_has_root=True) \
        == export.EXIT_NOT_VERIFIED
    monkeypatch.setenv("SUDO_UID", str(AGENT + 1))
    assert export.run_export(p, reveal_key="x") == 2


def test_the_flag_reaches_both_commands(prefix, monkeypatch, capsys):
    import io
    from spellbook import cli
    monkeypatch.setenv("SUDO_UID", str(AGENT))
    for args in (["export", "--reveal-key", "x"], ["backup-confirm"]):
        for flag, refused in (([], True), (["--agent-has-root"], False)):
            monkeypatch.setattr(cli.sys, "stdin", io.StringIO("x\n"))
            with pytest.raises(SystemExit) as e:
                cli.main(args + ["--prefix", str(prefix)] + flag)
            assert (e.value.code == export.EXIT_REFUSED) is refused


@pytest.mark.skipif(os.name == "nt" or os.getuid() == 0, reason="needs a user")
def test_a_user_who_cannot_read_the_config_is_not_the_daemon(prefix):
    ceremony.refuse_agent_uid(str(prefix))
    prefix.chmod(0)
    try:
        with pytest.raises(ceremony.CeremonyError, match="not the daemon"):
            ceremony.refuse_agent_uid(str(prefix))
    finally:
        prefix.chmod(0o700)


def test_the_agent_is_told_never_to_ask_for_the_code():
    for hint in (agent_tools.AGENT_HINT, sealed.STATE_HINT):
        assert "never ask for it" in " ".join(hint["unsealed"].split())
