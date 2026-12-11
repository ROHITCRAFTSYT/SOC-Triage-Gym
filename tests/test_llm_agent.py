"""LLM agent harness: strict parsing, key hygiene, no ground truth, resumable runs."""

from __future__ import annotations

import json
import urllib.error

import pytest

import llm_agent
import model_benchmark
from baselines import run_episode
from llm_agent import ChatError, EvidenceNotebook, LLMAgent, Provider, chat, parse_model_spec, parse_strict
from training.prompts import format_obs_prompt

FAKE_KEY = "hf_FAKEKEY0123456789abcdefSECRET"


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def test_parse_strict_takes_first_object_with_action_type():
    text = 'Thinking {"note": 1} then {"action_type": "noop"} and {"action_type": "submit_investigation"}'
    assert parse_strict(text) == {"action_type": "noop"}


def test_parse_strict_reads_fenced_json():
    assert parse_strict('```json\n{"action_type": "query_logs", "log_source": "dns"}\n```')["log_source"] == "dns"


@pytest.mark.parametrize("text", ["", "classify it as malicious", '{"action": "noop"}', "{broken"])
def test_parse_strict_has_no_keyword_fallback(text):
    assert parse_strict(text) is None


def test_model_spec_requires_known_provider():
    provider, model = parse_model_spec("hf:meta-llama/Llama-3.1-8B-Instruct")
    assert provider.name == "hf" and model == "meta-llama/Llama-3.1-8B-Instruct"
    with pytest.raises(ValueError):
        parse_model_spec("nowhere:model")
    with pytest.raises(ValueError):
        parse_model_spec("ollama:")


# ---------------------------------------------------------------------------
# Key hygiene
# ---------------------------------------------------------------------------


def test_chat_error_never_contains_the_key(monkeypatch):
    def boom(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, _Body(f"bad token {FAKE_KEY}".encode()))

    monkeypatch.setattr(llm_agent.urllib.request, "urlopen", boom)
    provider = Provider("fake", "https://example.invalid/v1", lambda: FAKE_KEY)
    with pytest.raises(ChatError) as exc:
        chat(provider, "m", [{"role": "user", "content": "hi"}])
    assert FAKE_KEY not in str(exc.value)
    assert "[REDACTED]" in str(exc.value)


def test_agent_does_not_hold_the_key():
    agent = LLMAgent("hf:some/model", chat_fn=_scripted([]))
    assert FAKE_KEY not in json.dumps(vars(agent), default=str)
    assert not any(isinstance(v, str) and v.startswith("hf_") for v in vars(agent).values())


def test_missing_key_is_an_error_not_an_anonymous_call():
    provider = Provider("fake", "https://example.invalid/v1", lambda: None)
    with pytest.raises(ChatError, match="no key"):
        chat(provider, "m", [])


class _Body:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read(self, *_):
        return self.data

    def close(self):
        pass


# ---------------------------------------------------------------------------
# Agent behaviour
# ---------------------------------------------------------------------------


def _scripted(replies: list[str]):
    """A chat_fn that returns scripted replies, then submits."""
    queue = list(replies)

    def fake(provider, model, messages, max_tokens=0):
        fake.prompts.append(messages)
        text = queue.pop(0) if queue else '{"action_type": "submit_investigation"}'
        return text, {"prompt_tokens": 10, "completion_tokens": 2, "cost": 0.0001}

    fake.prompts = []
    return fake


def test_unparseable_reply_becomes_noop_and_is_counted():
    fake = _scripted(["I think this is fine.", "still prose"])
    agent = LLMAgent("ollama:x", chat_fn=fake)
    result = run_episode(agent, "phishing", 42)
    assert agent.usage.parse_failures == 2
    assert result.submitted
    assert agent.usage.usd == pytest.approx(0.0001 * agent.usage.requests)


def test_evidence_from_tool_calls_reaches_the_next_prompt():
    fake = _scripted([])
    agent = LLMAgent("ollama:x", chat_fn=fake)
    from server.environment import SOCEnvironment

    env = SOCEnvironment()
    obs = env.reset("phishing", seed=42, mode="tier1_solo").model_dump(mode="json")
    aid = obs["alert_queue"][0]["alert_id"]
    agent.reset("phishing", 42, "tier1_solo", None)
    agent._last = {"action_type": "query_logs", "query_alert_id": aid, "log_source": "email_gateway"}
    from models import SOCAction

    obs = env.step(SOCAction.model_validate(agent._last)).model_dump(mode="json")
    agent.act(obs)
    prompt = fake.prompts[-1][1]["content"]
    assert "Evidence you gathered:" in prompt and aid in prompt


def test_default_prompt_is_unchanged_without_evidence():
    obs = {"alert_queue": [], "investigations": {}, "step": 3, "message": "x"}
    assert format_obs_prompt(obs, "tier1") == format_obs_prompt(obs, "tier1", evidence=None)
    assert "Evidence" not in format_obs_prompt(obs, "tier1")


@pytest.mark.parametrize("task", ["phishing", "team_phishing_escalation"])
def test_agent_ignores_the_answer_key(task):
    """Same scripted replies, scrambled config: identical prompts."""
    from scenarios import SCENARIO_REGISTRY

    a, b = _scripted(['{"action_type": "noop"}'] * 3), _scripted(['{"action_type": "noop"}'] * 3)
    agent_a, agent_b = LLMAgent("ollama:x", chat_fn=a), LLMAgent("ollama:x", chat_fn=b)
    run_episode(agent_a, task, 42)
    config = SCENARIO_REGISTRY[task](42)
    agent_b.reset(task, 42, "team" if task.startswith("team") else "tier1_solo", config)
    run_episode(agent_b, task, 42)
    assert a.prompts == b.prompts


def test_notebook_ignores_actions_without_an_alert():
    nb = EvidenceNotebook()
    nb.absorb({"log_results": [{"source": "dns", "raw": "x"}]}, {"action_type": "noop"})
    assert nb.render(set()) is None


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def test_run_model_is_resumable_and_writes_no_secret(tmp_path, monkeypatch):
    monkeypatch.setattr(llm_agent, "chat", _scripted([]))
    monkeypatch.setattr(model_benchmark, "LLMAgent", lambda spec: LLMAgent(spec, chat_fn=_scripted([])))
    path = tmp_path / "episodes.jsonl"
    first = model_benchmark.run_model("ollama:x", ["phishing"], [42, 123], path=path)
    again = model_benchmark.run_model("ollama:x", ["phishing"], [42, 123], path=path)
    assert len(first) == 2 and again == []
    text = path.read_text(encoding="utf-8")
    assert FAKE_KEY not in text and "Authorization" not in text
    row = json.loads(text.splitlines()[0])
    assert {"score", "requests", "prompt_tokens", "usd", "parse_failures"} <= row.keys()


def test_run_model_stops_at_the_cost_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(model_benchmark, "LLMAgent", lambda spec: LLMAgent(spec, chat_fn=_scripted([])))
    path = tmp_path / "episodes.jsonl"
    rows = model_benchmark.run_model("hf:x", ["phishing"], [1, 2, 3, 4], max_usd=0.0001, path=path)
    assert len(rows) == 1  # one episode crosses the cap, then the runner stops


def test_report_marks_unfinished_cells():
    eps = [
        {
            "model": "m",
            "task_id": "phishing",
            "seed": 42,
            "score": 0.5,
            "steps": 3,
            "requests": 3,
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "parse_failures": 0,
            "errors": 0,
            "usd": 0.0,
            "seconds": 1,
        },
        {
            "model": "m",
            "task_id": "phishing",
            "seed": 123,
            "score": 0.7,
            "steps": 3,
            "requests": 3,
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "parse_failures": 0,
            "errors": 0,
            "usd": 0.0,
            "seconds": 1,
        },
        {
            "model": "m",
            "task_id": "ransomware",
            "seed": 42,
            "score": 0.1,
            "steps": 3,
            "requests": 3,
            "prompt_tokens": 1,
            "completion_tokens": 1,
            "parse_failures": 0,
            "errors": 0,
            "usd": 0.0,
            "seconds": 1,
        },
    ]
    md = model_benchmark.render_report(eps)
    assert "| `phishing` | 0.600 |" in md
    assert "| `ransomware` | – |" in md


def test_invalid_action_is_a_wasted_step_not_a_crash():
    bad = (
        '{"action_type": "enrich_indicator", "indicator": "WS-1", "indicator_type": "hostname", "query_alert_id": "x"}'
    )
    agent = LLMAgent("ollama:x", chat_fn=_scripted([bad]))
    result = run_episode(agent, "phishing", 42)
    assert agent.usage.invalid_actions == 1 and result.submitted


def test_rejected_action_is_explained_in_the_next_prompt():
    bad = (
        '{"action_type": "enrich_indicator", "indicator": "WS-1", "indicator_type": "hostname", "query_alert_id": "x"}'
    )
    fake = _scripted([bad, '{"action_type": "noop"}'])
    run_episode(LLMAgent("ollama:x", chat_fn=fake), "phishing", 42)
    second = fake.prompts[1][1]["content"]
    assert second.startswith("Your previous action was rejected") and "indicator_type" in second
    assert not fake.prompts[2][1]["content"].startswith("Your previous action was rejected")
