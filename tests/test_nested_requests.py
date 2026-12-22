"""A deeply nested request is refused; it never kills the process. Each case
runs in its own interpreter, because the failure is a crash."""
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src", "spellbook")

CASE = """
import spellbook.daemon
from spellbook.sign import parse_typed_data
sent = []
class Conn:
    def __init__(self, data): self.data = data
    def recv(self, n): d, self.data = self.data[:n], self.data[n:]; return d
    def sendall(self, b): sent.append(b)
    def close(self): pass
spellbook.daemon.peer_uid = lambda conn: 0
text = {text!r} * 200000
spellbook.daemon._serve_connection(Conn(text.encode() + b"\\n"), None)
assert b"bad json" in sent[0], sent
try:
    parse_typed_data(text)
except ValueError:
    print("refused")
"""


@pytest.mark.parametrize("text", ["[", '{"a":', '[{"a":'])
def test_a_deeply_nested_request_is_refused(text):
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    r = subprocess.run([sys.executable, "-c", CASE.format(text=text)],
                       env=env, capture_output=True, text=True, timeout=60)
    assert (r.returncode, r.stdout) == (0, "refused\n"), r.stderr[-800:]


def test_py_ecc_is_imported_in_one_place():
    for name in sorted(os.listdir(SRC)):
        if name.endswith(".py") and name != "_ecc.py":
            with open(os.path.join(SRC, name), encoding="utf-8") as f:
                assert not re.search(r"^\s*(from|import) py_ecc", f.read(),
                                     re.M), name
