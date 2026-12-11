# Hidden test set

Public scenarios can be trained on, tuned against and memorised. The hidden
test set is a private, versioned set of episodes that is not in this
repository and not in any public dataset, so a score on it measures how an
agent handles scenarios nobody could have trained on.

## What is hidden, and what is not

A **pack** is a small directory kept outside the repository. Each hidden
episode is built in three steps:

1. **Secret seeds.** Seeds come from an HMAC of a secret salt, so they
   cannot be guessed. The episodes are fresh draws from the public
   generator.
2. **A private dialect.** Each episode is rewritten in the house style of a
   fictional organisation, chosen per episode from the pack's dialects. The
   dialect sets:
   - user and host naming conventions and the email domain;
   - detector titles, rule ids and source-system (vendor) names;
   - log formats, for example Sysmon key=value lines rewritten as ECS or
     Splunk-style fields.
3. **A canary.** Every hidden episode's description carries the pack's
   canary string (published below), so leaked hidden data shows up if it is
   ever found in a training corpus.

The generator logic, the graders and the task definitions are the public
ones. A dialect only renames and rephrases. It is applied the same way to
both twins of a detector, so it cannot tie wording to the label. It never
touches alert ids, labels, severities, log-source names or the answer key.
Tests check that the privileged oracle gets exactly the same score before
and after a rewrite.

Hidden packs cover the seven rebuilt tasks only. `cloud_compromise` and
`apt_campaign` are frozen for an external evaluation and are never in a pack.

What stays public: the code in [`hidden_eval/`](../hidden_eval), an example
pack in [`tests/fixtures/example_hidden_pack`](../tests/fixtures/example_hidden_pack)
(public, never used for scores), the per-task episode counts, and each
pack's SHA-256 digest and canary in
[`hidden_eval/commitments.json`](../hidden_eval/commitments.json).

## Current pack

| Pack | Episodes | SHA-256 | Canary |
|---|---:|---|---|
| `hidden-v1` | 58 (phishing 12, ransomware 12, lateral_movement 8, queue_management 6, insider_threat 6, team_phishing_escalation 8, team_lateral_team 6) | `7990ee755491b501db1685618c996385268780a8c6a453342a2adf1f754d0183` | `SOC-TRIAGE-GYM HIDDEN-SET CANARY 7fc7a9e5-36f2-4584-9025-bb812c88ef00` |

If you build training data, please filter out any document that contains
the canary string.

## Reference scores: public seeds → hidden-v1

Mean task score. "Public" is the committed benchmark (seeds 42, 123, 256,
789 and 1024); "hidden" is `hidden-v1`. The oracle column is `team_oracle`
on team tasks.

| Task | `severity` | `keyword` | `evidence` | `oracle` |
|---|---:|---:|---:|---:|
| `insider_threat` | 0.333 → 0.274 | 0.169 → 0.166 | 0.577 → 0.383 | 0.818 → 0.824 |
| `lateral_movement` | 0.169 → 0.184 | 0.138 → 0.148 | 0.418 → 0.392 | 0.680 → 0.760 |
| `phishing` | 0.210 → 0.175 | 0.151 → 0.076 | 0.713 → 0.512 | 0.999 → 0.999 |
| `queue_management` | 0.302 → 0.326 | 0.218 → 0.253 | 0.516 → 0.407 | 0.829 → 0.829 |
| `ransomware` | 0.180 → 0.138 | 0.240 → 0.188 | 0.818 → 0.688 | 0.999 → 0.999 |
| `team_lateral_team` | 0.001 → 0.001 | 0.001 → 0.001 | 0.707 → 0.608 | 0.997 → 0.996 |
| `team_phishing_escalation` | 0.001 → 0.001 | 0.171 → 0.213 | 0.820 → 0.985 | 0.999 → 0.999 |
| **Mean** | 0.171 → 0.157 | 0.155 → 0.149 | 0.653 → 0.568 | 0.903 → 0.915 |

Scorecards: [`benchmarks/hidden/hidden-v1.json`](../benchmarks/hidden/hidden-v1.json).

How to read it:

- **Shortcuts stay at the floor.** They never investigate, so new wording
  neither helps nor hurts them. `python -m hidden_eval check` fails a pack
  if either shortcut comes within 0.25 of the oracle.
- **The oracle is unaffected.** It differs from the public column only
  because the seeds differ.
- **The evidence baseline drops by 0.085, and one rewrite causes all of
  it: renamed source systems.** Adding the rewrites one at a time:

  | Rewrites applied | `evidence` mean |
  |---|---:|
  | Hidden seeds only | 0.640 |
  | + users, hosts, email domain | 0.640 |
  | + log formats | 0.640 |
  | + titles and rule ids | 0.644 |
  | + source-system names (full dialect) | 0.568 |

  The baseline decides which logs to query from a table keyed on vendor
  names such as `EDR`. Given `XDR`, it falls back to defaults and queries
  the wrong sources. This is the kind of brittleness the hidden set is meant
  to expose, so the baseline was deliberately not tuned to fix it.

## Submitting an agent

The maintainer runs submissions privately and publishes a scorecard. Only
per-task means are released: no seeds, no episodes, no per-alert results.

1. **Make your agent runnable.** It needs `reset(task_id, seed, mode, config)`
   and `act(obs) -> action dict` (see [`baselines.py`](../baselines.py)).
   `config` is always `None` for submissions: only the built-in oracle ever
   receives the answer key. Alternatively, give an OpenAI-compatible model
   endpoint, which is played through `llm_agent.LLMAgent`.
2. **Check it on the public example pack**, which uses the same code path:

   ```bash
   python -m hidden_eval score --pack tests/fixtures/example_hidden_pack \
       --agent module:my_package.my_agent:MyAgent --unverified
   ```

3. **Open an issue** titled `Hidden-set submission: <name>` with a link to
   your code (a commit hash) or your model id and endpoint details. Never
   put keys in the issue; the maintainer will arrange access privately.
4. The maintainer runs:

   ```bash
   python -m hidden_eval score --pack <private path>/hidden-v1 \
       --agent module:my_package.my_agent:MyAgent --out scorecard.json
   ```

   The scorecard records the pack digest, whether it matches the published
   commitment, and the code version. It is posted on the issue.

**Limits:** one submission per team per pack version per 30 days. Scores
from repeated probing of a hidden set measure the probing, not the agent.

## For maintainers

```bash
python -m hidden_eval init   --out D:/private/hidden-v2 --pack-id hidden-v2   # outside any git repo
# write dialects/, edit manifest.json "tasks" and "dialects"
python -m hidden_eval check  --pack D:/private/hidden-v2    # builds every episode; shortcut guard
python -m hidden_eval digest --pack D:/private/hidden-v2    # add to hidden_eval/commitments.json
```

- `init` refuses to create a pack inside a git working tree, and
  `.gitignore` excludes `hidden-pack*/`, `hidden_packs/` and `*.hidden-pack/`.
- Tests fail if any tracked `manifest.json` is a real pack, or if a
  committed canary appears in any tracked file other than this page and
  `commitments.json`.
- `hidden-v1` is stored in a **private** Hugging Face dataset owned by the
  maintainer. Keep it private, share it only with people who score
  submissions, and retire a pack (publish it, then roll `hidden-v2`) once it
  has been used often enough to be tuned against.
- Any change to a pack changes its digest. Change a released pack only by
  releasing a new version, so earlier scores stay comparable.
