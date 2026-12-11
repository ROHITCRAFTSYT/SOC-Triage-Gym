"""
Benchmark real language models next to the reference baselines.
================================================================

    python model_benchmark.py --models ollama:llama3.1 --seeds 42,123,256
    python model_benchmark.py --models hf:meta-llama/Llama-3.3-70B-Instruct \\
        --price 0.10,0.32 --max-usd 1.00
    python model_benchmark.py --report          # rebuild the table only

Each model plays every task through ``llm_agent.LLMAgent`` (strict JSON,
no fallback policy, never sees ground truth). Episodes are appended to
``benchmarks/models/episodes.jsonl`` as they finish, so a run can be stopped
and resumed. ``--report`` writes ``benchmarks/models/results.md``: each
model's mean task score beside ``severity``, ``keyword``, ``evidence`` and
the oracle on the same seeds.

Cost: hosted providers bill per token. ``--price IN,OUT`` (USD per million
tokens) turns on a running estimate, and ``--max-usd`` stops the run before
an episode starts once the estimate reaches the cap. Usage is counted from
the provider's own token counts.

Keys never touch this file's output: ``llm_agent`` reads them at call time
from the environment or the provider CLI, and only usage numbers are saved.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

from baselines import SOLO_TASKS, TEAM_TASKS, make_agent, run_episode
from llm_agent import LLMAgent

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent
OUT_DIR = ROOT / "benchmarks" / "models"
EPISODES = OUT_DIR / "episodes.jsonl"
TASKS: tuple[str, ...] = SOLO_TASKS + TEAM_TASKS
DEFAULT_SEEDS: tuple[int, ...] = (42, 123, 256)
REFERENCES: tuple[str, ...] = ("severity", "keyword", "evidence", "oracle")


# ---------------------------------------------------------------------------
# Episodes
# ---------------------------------------------------------------------------


def load_episodes(path: Path = EPISODES) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def cost_usd(prompt_tokens: int, completion_tokens: int, price: tuple[float, float] | None) -> float:
    if not price:
        return 0.0
    return (prompt_tokens * price[0] + completion_tokens * price[1]) / 1_000_000


def run_model(
    spec: str,
    tasks: list[str],
    seeds: list[int],
    price: tuple[float, float] | None = None,
    max_usd: float | None = None,
    path: Path = EPISODES,
) -> list[dict]:
    """Play every (task, seed) not already in ``path``; append each result."""
    done = {(e["model"], e["task_id"], e["seed"]) for e in load_episodes(path)}
    spent = sum(e.get("usd", 0.0) for e in load_episodes(path) if e["model"] == spec)
    path.parent.mkdir(parents=True, exist_ok=True)
    new: list[dict] = []
    for task in tasks:
        for seed in seeds:
            if (spec, task, seed) in done:
                continue
            if max_usd is not None and spent >= max_usd:
                print(f"  stop: estimated spend ${spent:.4f} reached the ${max_usd:.2f} cap", flush=True)
                return new
            agent = LLMAgent(spec)
            started = time.monotonic()
            result = run_episode(agent, task, seed)
            usage = agent.usage
            # Prefer the provider's own billed cost; fall back to the --price estimate.
            usd = usage.usd or cost_usd(usage.prompt_tokens, usage.completion_tokens, price)
            spent += usd
            row = {
                "model": spec,
                "task_id": task,
                "seed": seed,
                "score": result.score,
                "steps": result.steps,
                "submitted": result.submitted,
                "requests": usage.requests,
                "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens,
                "parse_failures": usage.parse_failures,
                "invalid_actions": usage.invalid_actions,
                "invalid_examples": usage.invalid_examples,
                "errors": usage.errors,
                "usd": round(usd, 6),
                "seconds": round(time.monotonic() - started, 1),
            }
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")
            new.append(row)
            print(
                f"  {spec} {task:<26} seed={seed:<5} score={result.score:.3f} steps={result.steps} "
                f"parse_fail={usage.parse_failures} invalid={usage.invalid_actions} errors={usage.errors} ${spent:.4f}",
                flush=True,
            )
    return new


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


def reference_scores(tasks: list[str], seeds: list[int]) -> dict[str, dict[str, float]]:
    """Mean score of each reference agent per task on ``seeds`` (in-process, fast)."""
    out: dict[str, dict[str, float]] = defaultdict(dict)
    for name in REFERENCES:
        for task in tasks:
            agent_name = "team_oracle" if name == "oracle" and task in TEAM_TASKS else name
            scores = [run_episode(make_agent(agent_name), task, s).score for s in seeds]
            out[name][task] = statistics.fmean(scores)
    return out


def render_report(episodes: list[dict]) -> str:
    models = list(dict.fromkeys(e["model"] for e in episodes))
    by: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for e in episodes:
        by[(e["model"], e["task_id"])].append(e)
    seeds = sorted({e["seed"] for e in episodes})
    tasks = [t for t in TASKS if any((m, t) in by for m in models)]
    refs = reference_scores(tasks, seeds)

    cols = [*models, *REFERENCES]
    head = "| Task | " + " | ".join(f"`{c}`" for c in cols) + " |"
    lines = [
        "# Model baselines",
        "",
        f"Mean task score over seeds {', '.join(map(str, seeds))}. Models play through `llm_agent.LLMAgent`:"
        " strict JSON, no fallback policy, no ground truth. `oracle` is `team_oracle` on team tasks."
        " A dash means the model did not finish every seed of that task.",
        "",
        head,
        "|---|" + "---:|" * len(cols),
    ]
    means: dict[str, list[float]] = defaultdict(list)
    for task in tasks:
        cells = []
        for m in models:
            rows = by.get((m, task), [])
            if len(rows) == len(seeds):
                v = statistics.fmean(r["score"] for r in rows)
                means[m].append(v)
                cells.append(f"{v:.3f}")
            else:
                cells.append("–")
        for r in REFERENCES:
            means[r].append(refs[r][task])
            cells.append(f"{refs[r][task]:.3f}")
        lines.append(f"| `{task}` | " + " | ".join(cells) + " |")
    full = {c: len(means[c]) == len(tasks) for c in cols}
    lines.append(
        "| **Mean** | " + " | ".join(f"**{statistics.fmean(means[c]):.3f}**" if full[c] else "–" for c in cols) + " |"
    )

    lines += [
        "",
        "## Run cost and reliability",
        "",
        "| Model | Episodes | Requests | Prompt tokens | Completion tokens | Parse failures | Invalid actions | Request errors | Est. USD | Hours |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for m in models:
        rows = [e for e in episodes if e["model"] == m]
        s = {
            k: sum(r.get(k, 0) for r in rows)
            for k in (
                "requests",
                "prompt_tokens",
                "completion_tokens",
                "parse_failures",
                "invalid_actions",
                "errors",
                "usd",
                "seconds",
            )
        }
        lines.append(
            f"| `{m}` | {len(rows)} | {s['requests']} | {s['prompt_tokens']:,} | {s['completion_tokens']:,} | "
            f"{s['parse_failures']} | {s.get('invalid_actions', 0)} | {s['errors']} | {s['usd']:.4f} | {s['seconds'] / 3600:.1f} |"
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _price(value: str | None) -> tuple[float, float] | None:
    if not value:
        return None
    inp, out = (float(x) for x in value.split(","))
    return inp, out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--models", default="", help="comma-separated <provider>:<model> specs")
    p.add_argument("--tasks", default=",".join(TASKS))
    p.add_argument("--seeds", default=",".join(map(str, DEFAULT_SEEDS)))
    p.add_argument("--price", help="USD per million tokens, IN,OUT (enables the cost estimate)")
    p.add_argument("--max-usd", type=float, help="stop before an episode once the estimate reaches this")
    p.add_argument("--report", action="store_true", help="only rebuild benchmarks/models/results.md")
    args = p.parse_args(argv)

    tasks = [t for t in args.tasks.split(",") if t]
    unknown = set(tasks) - set(TASKS)
    if unknown:
        p.error(f"unknown tasks: {sorted(unknown)}")
    seeds = [int(s) for s in args.seeds.split(",") if s]
    if args.max_usd is not None and not args.price:
        p.error("--max-usd needs --price, so spend is bounded even if a provider reports no cost")

    if not args.report:
        for spec in [m for m in args.models.split(",") if m]:
            print(f"Running {spec} on {len(tasks)} tasks x {len(seeds)} seeds", flush=True)
            run_model(spec, tasks, seeds, _price(args.price), args.max_usd)

    episodes = load_episodes()
    if episodes:
        OUT_DIR.mkdir(parents=True, exist_ok=True)
        (OUT_DIR / "results.md").write_text(render_report(episodes), encoding="utf-8")
        print(f"Wrote {OUT_DIR / 'results.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
