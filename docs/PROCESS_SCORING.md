# Process scoring: rewarding how the alert was investigated

A correct label reached by guessing is worth less than one reached by reading
the evidence. On the seven rebuilt tasks, a quarter of the task score now comes
from the process score in [`graders/process.py`](../graders/process.py).
`cloud_compromise` and `apt_campaign` are frozen for an external evaluation and
are scored exactly as before.

## What is measured

The environment keeps an ordered, server-side trail of every evidence action:
log queries, threat-intel lookups, user and asset lookups, correlations and
verdicts. The trail is not part of the observation, so the API is unchanged.

For each alert, only evidence gathered **before its final verdict** counts.

| Part | Weight | Earned by |
|---|---:|---|
| Informed | 0.5 | At least one decisive check before the verdict |
| Depth | 0.3 | Two decisive checks (one earns half) |
| Precision | 0.2 | Decisive log queries over all log queries aimed at the alert |

A check is **decisive** when it targets this alert's evidence:

- a log query for this alert on a source that holds its deciding events,
- threat intel on one of its indicators,
- a lookup of its user or host,
- a correlation with another step of the same attack chain.

An alert scores 0 if it was never classified, if nothing decisive came before
its verdict, or if its verdict **changed with no decisive check in between**.
That last rule stops a guess, read the reward, flip loop from earning process
credit. The episode's process score is the mean over the queue, so doing
nothing scores 0.

The task score is `0.75 × outcome + 0.25 × process`. In team mode the blend
applies to the individual (task grader) part, which is 60% of the final team
score.

The breakdown from `/grader` shows `outcome`, `process` and diagnostics:
`process_informed_share`, `process_mean_decisive_checks`,
`process_unsupported_revisions` and `process_checks_after_verdict`.

## The label no longer comes back in text

On the rebuilt tasks, the classify result used to say `[Correct]` or
`[Check your evidence]`, so a text-only agent could guess, read the result
and flip. It now says `Recorded.` on those tasks. The numeric step reward still
differs by correctness, since GRPO training shapes on it; the process score's
revision rule is what keeps that reward from paying off as a shortcut. Frozen
tasks keep the old text.

## The fair evidence baseline

[`evidence_baseline.py`](../evidence_baseline.py) is a fair reference agent.
For each alert it queries the log sources an analyst would open for that
detector type, looks up the user and the first external indicator, and then
scores what it read against a frozen lexicon of attack cues (credential-theft
tools, MFA fatigue, unmanaged devices, staging and exfiltration tools) and
benign cues (approvals, change tickets, compliant devices, vendor history).
Attack verdicts get an ATT&CK technique and a response picked from the
detector type.

It never reads ground truth, step rewards or result messages.
[`tests/test_evidence_baseline.py`](../tests/test_evidence_baseline.py) inverts
every label after reset and checks the agent's actions are identical on every
task.

The lexicon was written from general SOC knowledge, not tuned to the labels.
It still shares vocabulary with the scenario templates, so treat it as what
careful rule-based reading achieves on these scenarios, not as a measure of
general skill. A held-out scenario set with different phrasing is the planned
check on that.

## Before and after

Mean task score over seeds 42, 123, 256, 789 and 1024. "Before" is the label-leak
fix (PR #64) without process scoring; `evidence` did not exist then, so its
before column is the same agent run against that code.

| Task | `severity` | `keyword` | `evidence` | `oracle` |
|---|---:|---:|---:|---:|
| `phishing` | 0.280 → 0.210 | 0.201 → 0.151 | 0.640 → 0.713 | 0.999 → 0.999 |
| `ransomware` | 0.240 → 0.180 | 0.320 → 0.240 | 0.780 → 0.818 | 0.999 → 0.999 |
| `lateral_movement` | 0.225 → 0.169 | 0.184 → 0.138 | 0.300 → 0.418 | 0.714 → 0.680 |
| `queue_management` | 0.402 → 0.302 | 0.291 → 0.218 | 0.464 → 0.516 | 0.871 → 0.829 |
| `insider_threat` | 0.444 → 0.333 | 0.226 → 0.169 | 0.537 → 0.577 | 0.852 → 0.818 |
| `team_phishing_escalation` | 0.001 → 0.001 | 0.201 → 0.171 | 0.799 → 0.820 | 0.999 → 0.999 (`team_oracle`) |
| `team_lateral_team` | 0.001 → 0.001 | 0.001 → 0.001 | 0.660 → 0.707 | 0.999 → 0.997 (`team_oracle`) |
| `cloud_compromise` (frozen) | 0.560 → 0.560 | 0.560 → 0.560 | 0.660 → 0.660 | 0.940 → 0.940 |
| `apt_campaign` (frozen) | 0.633 → 0.633 | 0.396 → 0.396 | 0.486 → 0.486 | 0.800 → 0.800 |

The shortcuts lose a quarter of their score, because they never look at
evidence. The evidence agent gains, since it investigates before every
verdict. The oracle dips on the three large queues: their step budgets cannot
fit evidence for every alert plus every technique and response, so its
evidence-first plan gives up some of those.
