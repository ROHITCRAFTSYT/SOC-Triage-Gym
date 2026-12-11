"""Ruff must be pinned to one version everywhere.

The dev extra, pre-commit and the CI lint job each pin ruff. Dependabot bumps
only ``pyproject.toml``, so they silently drifted (0.17.6 vs 0.15.22) and the
formatter disagreed between a laptop and CI. This makes drift a test failure.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _one(pattern: str, path: str) -> str:
    matches = re.findall(pattern, (ROOT / path).read_text(encoding="utf-8"))
    assert len(matches) == 1, f"expected exactly one ruff pin in {path}, found {matches}"
    return matches[0]


def test_ruff_pinned_identically_everywhere():
    pins = {
        "pyproject.toml": _one(r'"ruff==([\d.]+)"', "pyproject.toml"),
        ".pre-commit-config.yaml": _one(r"ruff-pre-commit\s+rev: v([\d.]+)", ".pre-commit-config.yaml"),
        ".github/workflows/ci.yml": _one(r'"ruff==([\d.]+)"', ".github/workflows/ci.yml"),
    }
    assert len(set(pins.values())) == 1, f"ruff pins disagree: {pins}"
