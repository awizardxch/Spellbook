"""install.sh runs this drill and rolls the install back if it fails, so a
daemon change that breaks the drill breaks every install and upgrade."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_the_installers_off_chain_drill_passes(tmp_path):
    out = tmp_path / "drill-status.json"
    r = subprocess.run(
        [sys.executable, "-m", "spellbook.drill",
         "--vectors", os.path.join(ROOT, "vectors", "vectors.json"),
         "--status-out", str(out)],
        env={**os.environ, "PYTHONPATH": os.path.join(ROOT, "src")},
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr
    status = json.loads(out.read_text())
    assert status["off_chain"] == "green"
    assert status["on_chain"] == "pending-explicit-authorization"
