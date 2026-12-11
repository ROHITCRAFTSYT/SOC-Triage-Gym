"""
LLM agent for the model benchmark: any OpenAI-compatible chat endpoint.
=======================================================================

``LLMAgent`` plays SOC-Triage-Gym through the same text interface a trained
model would: the role's system prompt, ``training.prompts.format_obs_prompt``,
and one JSON action per reply. Two things differ from the training prompt.

* It passes ``evidence=``: an **evidence notebook** of what the agent's own
  tool calls returned (log lines, intel, user and asset records), per alert.
  Since the label-leak fix, the deciding signal is in that evidence, and the
  training prompt shows none of it.
* Parsing is strict: the first JSON object with an ``action_type``. A reply
  without one becomes a ``noop`` and is counted as a parse failure. There is
  no keyword fallback and no heuristic fallback, so the score is the model's.

Keys: providers read their key at call time from an environment variable or
the provider's own CLI or cache, never from this repo. Keys are not stored on
the agent, not written to results, and redacted from any error text.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from models import ScenarioConfig, SOCAction
from training.prompts import ROLE_SYSTEM_PROMPTS, SOLO_SYSTEM_PROMPT, format_obs_prompt

MAX_TOKENS = 400
REQUEST_TIMEOUT_S = 600
RETRIES = 4
NOTEBOOK_ALERTS = 3  # alerts whose notes are shown, most recently worked first
NOTEBOOK_LINES = 8  # lines of notes per alert
NOTE_CHARS = 180
MAX_INVALID_EXAMPLES = 5


# ---------------------------------------------------------------------------
# Providers and keys
# ---------------------------------------------------------------------------


def _hf_key() -> str | None:
    key = os.environ.get("HF_TOKEN")
    if key:
        return key
    path = pathlib.Path.home() / ".cache" / "huggingface" / "token"
    return path.read_text(encoding="utf-8").strip() if path.exists() else None


def _gh_key() -> str | None:
    key = os.environ.get("GITHUB_TOKEN")
    if key:
        return key
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


@dataclass(frozen=True)
class Provider:
    """An OpenAI-compatible endpoint. ``key`` is a function, called per request."""

    name: str
    base_url: str
    key: Any = None  # Callable[[], str | None] | None
    extra: dict = field(default_factory=dict)  # merged into the request body


PROVIDERS: dict[str, Provider] = {
    # Local Ollama: free, no key.
    "ollama": Provider("ollama", "http://localhost:11434/v1", None, {"options": {"num_ctx": 8192}}),
    # Hugging Face Inference Providers (router). Free tier has small monthly credits.
    "hf": Provider("hf", "https://router.huggingface.co/v1", _hf_key),
    # GitHub Models (free, rate-limited tier) via the gh CLI login.
    "github": Provider("github", "https://models.github.ai/inference", _gh_key),
}


def parse_model_spec(spec: str) -> tuple[Provider, str]:
    """``"ollama:llama3.1"`` -> (Provider, "llama3.1")."""
    provider, _, model = spec.partition(":")
    if provider not in PROVIDERS or not model:
        raise ValueError(f"model spec must be <provider>:<model> with provider in {sorted(PROVIDERS)}: {spec!r}")
    return PROVIDERS[provider], model


class ChatError(RuntimeError):
    """A chat call failed after retries. The message never contains the key."""


def _redact(text: str, secret: str | None) -> str:
    return text.replace(secret, "[REDACTED]") if secret else text


def chat(provider: Provider, model: str, messages: list[dict], max_tokens: int = MAX_TOKENS) -> tuple[str, dict]:
    """One completion. Returns (text, usage). Retries 429 and 5xx with backoff."""
    secret = provider.key() if provider.key else None
    if provider.key and not secret:
        raise ChatError(f"no key available for provider {provider.name!r}")
    body = {"model": model, "messages": messages, "max_tokens": max_tokens, "temperature": 0, **provider.extra}
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    last = ""
    for attempt in range(RETRIES):
        req = urllib.request.Request(
            f"{provider.base_url}/chat/completions", data=json.dumps(body).encode(), headers=headers
        )
        try:
            with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT_S) as resp:
                raw = resp.read()
            data = json.loads(raw)
            text = (data["choices"][0]["message"].get("content") or "").strip()
            return text, data.get("usage") or {}
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}: {exc.read()[:300].decode(errors='replace')}"
            if exc.code not in (429, 500, 502, 503, 504):
                break
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, KeyError, IndexError) as exc:
            last = f"{type(exc).__name__}: {exc}"
        time.sleep(min(60, 5 * 2**attempt))
    raise ChatError(_redact(f"{provider.name}:{model} failed: {last}", secret))


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def parse_strict(text: str) -> dict | None:
    """First JSON object in ``text`` that has an ``action_type``; else None."""
    decoder = json.JSONDecoder()
    i = text.find("{")
    while i != -1:
        try:
            obj, _ = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("action_type"), str):
            return obj
        i = text.find("{", i + 1)
    return None


# ---------------------------------------------------------------------------
# Evidence notebook
# ---------------------------------------------------------------------------


class EvidenceNotebook:
    """What the agent's own tool calls returned, grouped by alert."""

    def __init__(self) -> None:
        self.notes: dict[str, list[str]] = {}
        self.recent: list[str] = []

    def absorb(self, obs: dict[str, Any], action: dict[str, Any] | None) -> None:
        if not action:
            return
        aid = action.get("query_alert_id") or action.get("alert_id") or _alert_for(obs, action)
        if not aid:
            return
        lines: list[str] = []
        for entry in obs.get("log_results") or []:
            src = entry.get("source")
            lines.append(f"[{src}] {entry.get('raw') or entry.get('event_type')}")
        if action.get("action_type") == "query_logs" and not obs.get("log_results"):
            lines.append(f"[{action.get('log_source')}] no events")
        for intel in obs.get("enrichment_results") or []:
            tags = ",".join(intel.get("tags") or [])
            lines.append(
                f"[intel] {intel.get('indicator')} malicious={intel.get('malicious')} "
                f"score={intel.get('threat_score')} {intel.get('threat_type') or ''} {tags}".rstrip()
            )
        user = obs.get("user_info")
        if user:
            acts = "; ".join(user.get("recent_actions") or []) or "none"
            lines.append(
                f"[user] {user.get('username')} role={user.get('role')} dept={user.get('department')} "
                f"privileged={user.get('is_privileged')} recent: {acts}"
            )
        asset = obs.get("asset_info")
        if asset:
            lines.append(
                f"[asset] {asset.get('hostname')} {asset.get('asset_type')} crit={asset.get('criticality')} "
                f"{asset.get('recent_activity_summary') or ''}".rstrip()
            )
        if lines:
            self.notes.setdefault(aid, []).extend(line[:NOTE_CHARS] for line in lines)
            self.recent = [aid] + [a for a in self.recent if a != aid]

    def render(self, done: set[str]) -> str | None:
        shown = [a for a in self.recent if a not in done][:NOTEBOOK_ALERTS]
        if not shown:
            return None
        out = ["Evidence you gathered:"]
        for aid in shown:
            notes = self.notes[aid]
            out.append(f"{aid}:")
            out.extend(f"  {n}" for n in notes[-NOTEBOOK_LINES:])
        return "\n".join(out)


def _alert_for(obs: dict[str, Any], action: dict[str, Any]) -> str | None:
    """Which alert a user/asset/intel lookup was about (first alert naming it)."""
    value = action.get("username") or action.get("hostname") or action.get("indicator")
    if not value:
        return None
    for alert in obs.get("alert_queue") or []:
        if any(value in vals for vals in (alert.get("indicators") or {}).values()):
            return alert["alert_id"]
    return None


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------


@dataclass
class Usage:
    requests: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    parse_failures: int = 0
    invalid_actions: int = 0  # parsed JSON the API would reject (422); played as noop
    invalid_examples: list[str] = field(default_factory=list)  # first few, for diagnosis
    errors: int = 0
    seconds: float = 0.0
    usd: float = 0.0  # as reported by the provider (HF router reports ``cost``)


class LLMAgent:
    """Benchmark agent backed by a chat model. Never reads ground truth."""

    def __init__(self, spec: str, chat_fn=chat) -> None:
        self.name = spec
        self.provider, self.model = parse_model_spec(spec)
        self._chat = chat_fn
        self.usage = Usage()
        self._notebook = EvidenceNotebook()
        self._last: dict[str, Any] | None = None
        self._rejected: str | None = None
        self._mode = "tier1_solo"

    # The config is accepted for interface compatibility and never read.
    def reset(self, task_id: str, seed: int, mode: str, config: ScenarioConfig | None) -> None:
        self._notebook = EvidenceNotebook()
        self._last = None
        self._rejected = None
        self._mode = mode

    def act(self, obs: dict[str, Any]) -> dict[str, Any]:
        self._notebook.absorb(obs, self._last)
        role = obs.get("current_role") or "solo"
        system = SOLO_SYSTEM_PROMPT if role == "solo" else ROLE_SYSTEM_PROMPTS[role]
        invs = obs.get("investigations") or {}
        done = {aid for aid, inv in invs.items() if inv.get("classification")}
        prompt = format_obs_prompt(obs, role, evidence=self._notebook.render(done))
        if self._rejected:
            # What the HTTP API would have answered (422), so the model can correct itself.
            prompt = f"Your previous action was rejected and not executed: {self._rejected}\n{prompt}"
            self._rejected = None
        messages = [{"role": "system", "content": system}, {"role": "user", "content": prompt}]
        started = time.monotonic()
        try:
            text, usage = self._chat(self.provider, self.model, messages)
        except ChatError:
            self.usage.errors += 1
            text, usage = "", {}
        self.usage.seconds += time.monotonic() - started
        self.usage.requests += 1
        self.usage.prompt_tokens += int(usage.get("prompt_tokens") or 0)
        self.usage.completion_tokens += int(usage.get("completion_tokens") or 0)
        self.usage.usd += float(usage.get("cost") or 0.0)
        action = parse_strict(text)
        if action is None:
            self.usage.parse_failures += 1
            action = {"action_type": "noop"}
        if role != "solo":
            action["role"] = role
        else:
            action.pop("role", None)
        try:
            SOCAction.model_validate(action)
        except ValidationError as exc:
            # The HTTP API would answer 422; in-process the step is spent on a
            # noop and the error is shown in the next prompt.
            self.usage.invalid_actions += 1
            err = exc.errors()[0]
            where = ".".join(str(x) for x in err.get("loc", ()))
            self._rejected = f"{action.get('action_type')}: {where} {err.get('msg', '')}"[:200]
            if len(self.usage.invalid_examples) < MAX_INVALID_EXAMPLES:
                self.usage.invalid_examples.append(self._rejected)
            action = {"action_type": "noop"} if role == "solo" else {"action_type": "noop", "role": role}
        self._last = action
        return action
