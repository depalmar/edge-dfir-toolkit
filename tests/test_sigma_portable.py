"""The Sigma rules must load in offline engines, not only convert to a SIEM query."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_sigma_regexes_use_no_lookaround():
    """Offline Sigma engines built on linear-time regex refuse lookaround, and one refuses the whole folder with it."""
    def patterns(node, key=""):
        if isinstance(node, dict):
            for k, v in node.items():
                yield from patterns(v, k)
        elif isinstance(node, list):
            for v in node:
                yield from patterns(v, key)
        elif "|re" in key:
            yield node
    n = 0
    for f in ROOT.glob("[0-9][0-9]-*/*.yml"):
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            for pat in patterns(doc["detection"]):
                n += 1
                assert not re.search(r"\(\?(=|!|<=|<!)", pat), f"{f.name}: {pat}"
    assert n
