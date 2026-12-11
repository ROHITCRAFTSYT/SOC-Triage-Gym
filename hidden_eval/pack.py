"""
Hidden packs: a private, versioned set of evaluation scenarios.
===============================================================

A pack is a directory kept **outside** the public repository::

    manifest.json
    dialects/<name>.json      (one or more; see hidden_eval.dialect)

``manifest.json``::

    {
      "format": "soc-triage-gym-hidden-pack/1",
      "pack_id": "hidden-v1",
      "salt": "<64 hex chars, secret>",
      "canary": "<published canary string>",
      "tasks": {"phishing": 12, "lateral_movement": 8, ...},
      "dialects": ["dialects/northwind.json", ...]
    }

What is hidden: the seeds (derived from the secret salt, so they cannot be
guessed from the public generator) and the dialects (naming, detector names
and log phrasing the public scenarios never use). The generator logic is the
public one, so a hidden episode tests the same skill on scenarios no one
could have trained on.

The pack digest (SHA-256 over the manifest and dialects, canonical JSON) is
published in ``hidden_eval/commitments.json``. A scorecard names the digest
it was produced with, so published hidden scores are tied to one fixed set.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from graders.process import PROCESS_SCORED_TASKS
from models import ScenarioConfig
from scenarios import SCENARIO_REGISTRY

from .dialect import apply_dialect

PACK_FORMAT = "soc-triage-gym-hidden-pack/1"
# Hidden packs cover the rebuilt tasks only. cloud_compromise and apt_campaign
# are frozen for an external evaluation and stay out of every pack.
HIDDEN_TASKS: frozenset[str] = frozenset(PROCESS_SCORED_TASKS)
SEED_SPACE = 2**31 - 1
COMMITMENTS = Path(__file__).with_name("commitments.json")


class PackError(ValueError):
    """The pack is malformed or does not match its published commitment."""


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class HiddenPack:
    root: Path
    manifest: dict[str, Any]
    dialects: tuple[dict[str, Any], ...]

    # -- loading -----------------------------------------------------------

    @classmethod
    def load(cls, root: str | Path) -> HiddenPack:
        root = Path(root)
        try:
            manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PackError(f"cannot read {root / 'manifest.json'}: {exc}") from exc
        if manifest.get("format") != PACK_FORMAT:
            raise PackError(f"manifest format must be {PACK_FORMAT!r}")
        for key in ("pack_id", "salt", "canary", "tasks", "dialects"):
            if key not in manifest:
                raise PackError(f"manifest is missing {key!r}")
        if len(bytes.fromhex(manifest["salt"])) < 16:
            raise PackError("salt must be at least 16 random bytes, hex-encoded")
        bad = set(manifest["tasks"]) - HIDDEN_TASKS
        if bad:
            raise PackError(f"tasks not allowed in a hidden pack: {sorted(bad)} (allowed: {sorted(HIDDEN_TASKS)})")
        if not manifest["dialects"]:
            raise PackError("a pack needs at least one dialect")
        dialects = []
        for rel in manifest["dialects"]:
            path = (root / rel).resolve()
            if root.resolve() not in path.parents:
                raise PackError(f"dialect path escapes the pack: {rel}")
            dialects.append(json.loads(path.read_text(encoding="utf-8")))
        return cls(root, manifest, tuple(dialects))

    # -- identity ----------------------------------------------------------

    @property
    def pack_id(self) -> str:
        return self.manifest["pack_id"]

    @property
    def canary(self) -> str:
        return self.manifest["canary"]

    def digest(self) -> str:
        h = hashlib.sha256()
        h.update(_canonical(self.manifest))
        for d in self.dialects:
            h.update(_canonical(d))
        return h.hexdigest()

    def committed_digest(self) -> str | None:
        if not COMMITMENTS.exists():
            return None
        return json.loads(COMMITMENTS.read_text(encoding="utf-8")).get(self.pack_id, {}).get("sha256")

    def verify(self) -> None:
        """Raise if this pack's digest differs from the published commitment."""
        committed = self.committed_digest()
        if committed is not None and committed != self.digest():
            raise PackError(f"{self.pack_id}: digest {self.digest()} does not match commitment {committed}")

    # -- episodes ----------------------------------------------------------

    def _mac(self, message: str) -> int:
        key = bytes.fromhex(self.manifest["salt"])
        return int.from_bytes(hmac.new(key, message.encode(), hashlib.sha256).digest()[:8], "big")

    def seeds(self, task_id: str) -> list[int]:
        return [self._mac(f"seed:{task_id}:{i}") % SEED_SPACE for i in range(int(self.manifest["tasks"][task_id]))]

    def episodes(self) -> list[tuple[str, int]]:
        return [(t, s) for t in sorted(self.manifest["tasks"]) for s in self.seeds(t)]

    def build(self, task_id: str, seed: int) -> ScenarioConfig:
        """Generate (task, seed) with the public generator, then apply this episode's dialect."""
        config = SCENARIO_REGISTRY[task_id](seed=seed).generate()
        dialect = self.dialects[self._mac(f"dialect:{task_id}:{seed}") % len(self.dialects)]
        config = apply_dialect(config, dialect)
        return config.model_copy(update={"description": f"{config.description} [{self.canary}]"})
