"""
Hidden test set CLI.
====================

    python -m hidden_eval init   --out PATH            # new private pack (fresh salt + canary)
    python -m hidden_eval digest --pack PATH           # SHA-256 to publish as a commitment
    python -m hidden_eval check  --pack PATH           # build every episode; shortcut guard
    python -m hidden_eval score  --pack PATH --agent evidence[,oracle,...] [--out card.json]

See docs/HIDDEN_TEST_SET.md for the submission process.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import uuid
from pathlib import Path

from .pack import PACK_FORMAT, HiddenPack, PackError
from .run import render_table, score

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass

DEFAULT_COUNTS = {
    "phishing": 12,
    "ransomware": 12,
    "lateral_movement": 8,
    "queue_management": 6,
    "insider_threat": 6,
    "team_phishing_escalation": 8,
    "team_lateral_team": 6,
}
# A shortcut that never investigates must stay this far below the oracle.
SHORTCUT_MARGIN = 0.25

_DIALECT_TEMPLATE = {
    "name": "CHANGE-ME",
    "email_domain": "example.org",
    "user_scheme": "first_initial_last",
    "host_scheme": "{site}-{kind}{num:04d}",
    "site": "HQ",
    "host_kinds": {},
    "titles": {},
    "rule_ids": {},
    "source_systems": {},
    "text": [],
}


def _inside_git_repo(path: Path) -> bool:
    return any((p / ".git").exists() for p in [path, *path.parents])


def cmd_init(args: argparse.Namespace) -> int:
    out = Path(args.out).resolve()
    if _inside_git_repo(out) and not args.allow_inside_repo:
        print(f"refusing: {out} is inside a git repository; a hidden pack must live outside it", file=sys.stderr)
        return 2
    if (out / "manifest.json").exists():
        print(f"refusing: {out / 'manifest.json'} already exists", file=sys.stderr)
        return 2
    (out / "dialects").mkdir(parents=True, exist_ok=True)
    manifest = {
        "format": PACK_FORMAT,
        "pack_id": args.pack_id,
        "salt": secrets.token_hex(32),
        "canary": f"SOC-TRIAGE-GYM HIDDEN-SET CANARY {uuid.uuid4()}",
        "tasks": DEFAULT_COUNTS,
        "dialects": ["dialects/dialect_a.json"],
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (out / "dialects" / "dialect_a.json").write_text(json.dumps(_DIALECT_TEMPLATE, indent=2), encoding="utf-8")
    print(f"Created {out}. Edit dialects/, then run: python -m hidden_eval check --pack {out}")
    return 0


def cmd_digest(args: argparse.Namespace) -> int:
    pack = HiddenPack.load(args.pack)
    print(json.dumps({pack.pack_id: {"sha256": pack.digest(), "canary": pack.canary}}, indent=2))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    pack = HiddenPack.load(args.pack)
    pack.verify()
    for task_id, seed in pack.episodes():
        pack.build(task_id, seed)  # raises on any broken rewrite
    print(f"{pack.pack_id}: {len(pack.episodes())} episodes build and validate")
    cards = [score(pack, a) for a in ("severity", "keyword", "evidence", "oracle")]
    print(render_table(cards))
    oracle = cards[-1]["tasks"]
    failures = [
        f"{c['agent']} on {t}: {v['mean']:.3f} vs oracle {oracle[t]['mean']:.3f}"
        for c in cards[:2]
        for t, v in c["tasks"].items()
        if v["mean"] > oracle[t]["mean"] - SHORTCUT_MARGIN
    ]
    if failures:
        print("Shortcut guard FAILED:\n  " + "\n  ".join(failures), file=sys.stderr)
        return 1
    print("Shortcut guard passed.")
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    pack = HiddenPack.load(args.pack)
    if not args.unverified:
        pack.verify()
    cards = [score(pack, a.strip(), progress=args.progress) for a in args.agent.split(",") if a.strip()]
    if args.out:
        Path(args.out).write_text(json.dumps(cards if len(cards) > 1 else cards[0], indent=2), encoding="utf-8")
    print(render_table(cards))
    for c in cards:
        flag = {True: "matches commitment", False: "DOES NOT match commitment", None: "no commitment"}
        print(f"{c['agent']}: {c['pack_id']} sha256={c['pack_sha256'][:16]}… ({flag[c['matches_commitment']]})")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m hidden_eval", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="create a new private pack")
    s.add_argument("--out", required=True)
    s.add_argument("--pack-id", default="hidden-v1")
    s.add_argument("--allow-inside-repo", action="store_true", help=argparse.SUPPRESS)
    s = sub.add_parser("digest", help="print the pack's commitment hash")
    s.add_argument("--pack", required=True)
    s = sub.add_parser("check", help="build every episode and run the shortcut guard")
    s.add_argument("--pack", required=True)
    s = sub.add_parser("score", help="score agents on the pack")
    s.add_argument("--pack", required=True)
    s.add_argument("--agent", required=True, help="comma-separated agent specs; see hidden_eval.run.load_agent")
    s.add_argument("--out", help="write the scorecard JSON here")
    s.add_argument("--progress", action="store_true")
    s.add_argument("--unverified", action="store_true", help="skip the commitment check (pack under development)")
    args = p.parse_args(argv)
    try:
        return {"init": cmd_init, "digest": cmd_digest, "check": cmd_check, "score": cmd_score}[args.cmd](args)
    except PackError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
