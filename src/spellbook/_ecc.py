"""py_ecc, imported without its side effect.

Importing py_ecc raises the interpreter's recursion limit to 100000. Before
Python 3.12 that limit is also what stops the C JSON parser, and the C stack
runs out first: one deeply nested request would kill the daemon instead of
raising RecursionError. Import py_ecc only through this module.
"""
import sys

from py_ecc.bls.ciphersuites import G2Basic
from py_ecc.bls12_381 import G1, curve_order, multiply

#: Far more than py_ecc's own recursion needs, far less than an 8 MB stack.
RECURSION_LIMIT = 5000

sys.setrecursionlimit(min(sys.getrecursionlimit(), RECURSION_LIMIT))

__all__ = ["G1", "G2Basic", "curve_order", "multiply"]
