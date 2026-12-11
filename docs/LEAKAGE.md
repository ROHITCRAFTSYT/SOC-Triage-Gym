# Label leakage: what leaked, what changed, how it is tested

A benchmark is only useful if an agent has to investigate to score well. Before
this change, the alert card (severity, title, description) gave the answer away
on most tasks. This page records the audit, the fix and the guard that keeps it
fixed.

## The probes

Three probes look only at what the alert card shows and never investigate.
They live in [`shortcuts.py`](../shortcuts.py).

| Probe | Rule |
|---|---|
| `severity` | `high` or `critical` means attack, anything else is benign. |
| `keyword` | A frozen lexicon of benign and attack cue words over the title, description and log snippet. |
| learned card probe | Naive Bayes trained on card tokens (words, token shapes, indicator kinds, severity) from 150 seeds, tested on 60 others. |

The `oracle` reads the ground truth. It is the ceiling, not a fair baseline.

Reproduce the table with:

```bash
python shortcuts.py --seeds 100-119
```

## Before and after

These tables predate [process scoring](PROCESS_SCORING.md), which now takes a
quarter of the score on the rebuilt tasks; current numbers are in the README
leaderboard and `python shortcuts.py`.

Each cell shows task score / label accuracy / precision of the probe's attack
calls. Before: seeds 42, 123, 256, 789, 1024 on `main`. After: seeds 100 to 119.

| Task | `severity` before | `severity` after | `keyword` before | `keyword` after | `oracle` before | `oracle` after |
|---|---:|---:|---:|---:|---:|---:|
| `phishing` | 0.560 / 100% / 100% | 0.280 / 50% / 40% | 0.560 / 100% / 100% | 0.300 / 60% / 50% | 0.880 | 0.999 |
| `ransomware` | 0.560 / 100% | 0.280 / 55% / 47% | 0.400 / 60% | 0.260 / 50% / 44% | 0.880 | 0.999 |
| `lateral_movement` | 0.340 / 80% / 100% | 0.213 / 41% / 54% | 0.340 / 80% | 0.201 / 45% / 66% | 0.750 | 0.758 |
| `queue_management` | 0.811 / 100% / 100% | 0.444 / 54% / 29% | 0.811 / 100% | 0.274 / 63% / 26% | 0.920 | 0.862 |
| `insider_threat` | 0.730 / 93% / 89% | 0.387 / 58% / 30% | 0.312 / 77% | 0.228 / 67% / 25% | 0.897 | 0.860 |
| `team_phishing_escalation` | 0.001 / 100% | 0.051 / 45% / 40% | 0.001 / 100% | 0.251 / 55% / 50% | n/a | 0.999 (`team_oracle`) |
| `team_lateral_team` | 0.001 / 88% | 0.001 / 48% / 49% | 0.001 / 95% | 0.001 / 51% / 56% | n/a | 0.999 (`team_oracle`) |
| `cloud_compromise` (frozen) | 0.560 / 100% | 0.480 / 100% / 100% | 0.560 / 100% | 0.480 / 100% / 100% | 0.940 | 0.920 |
| `apt_campaign` (frozen) | 0.633 / 92% / 93% | 0.633 / 92% / 93% | 0.396 / 77% | 0.397 / 77% / 100% | 0.800 | 0.800 |

The scripted team heuristic scored 0.999 on `team_phishing_escalation` and
0.800 on `team_lateral_team` before. It classifies by severity, so those
numbers came from the leak. It now scores 0.400 and 0.166
([`benchmarks/results.md`](../benchmarks/results.md)).

Learned card probe, accuracy against the majority-class rate:

| Task | Before | After |
|---|---:|---:|
| `phishing` | +20 points over majority | 48% vs 52% |
| `ransomware` | n/a | 48% vs 52% |
| `lateral_movement` | n/a (every alert was an attack) | 53% vs 64% |
| `queue_management` | +25 points over majority | 69% vs 72% |
| `insider_threat` | +30 points over majority | 66% vs 70% |
| `team_phishing_escalation` | n/a | 58% vs 58% |
| `team_lateral_team` | 100% vs 62% | 48% vs 53% |

## What changed

1. **Severity is decoupled from the label.** Every detection rule in
   [`scenarios/catalog/`](../scenarios/catalog/) has a malicious twin and a
   benign twin that share one card template. The card severity is the rule's
   base severity plus noise that ignores the label.
2. **Titles are neutral.** A card's title is the detection rule's name, the same
   for both twins. No card says "Known False Positive" or "Expected Behavior".
   The evidence that decides the label is in logs, enrichment, user and asset
   records.
3. **Seeds change the episode.** A seed now picks the attack path (stages drawn
   from initial access, foothold, credential access, lateral movement and
   objectives), the alert mix, the timing and the benign noise. Noise is drawn
   from the benign twins of detectors the attack used, or of detectors on a
   decoy path drawn exactly like an attack path, so a detector's name does not
   shift the odds. Over 30 seeds, every multi-alert task produced 30 distinct alert sets; before, three
   tasks produced one.
4. **Evidence is log-backed.** Each finding carries raw Sysmon, Windows
   Security, Zeek, O365 and CloudTrail-styled lines, imperfect threat intel
   (unknown fresh infrastructure, stale hits on shared hosting) and background
   events, so the agent has to read logs to decide.
5. **Graders stop rewarding inaction or constant answers.** Benign true
   positives are scored like false positives in team mode (classify correctly,
   do not contain). Missed-attack penalties are normalized so an empty
   submission gets nothing.

## Frozen tasks

`cloud_compromise` and `apt_campaign` are held out for an external evaluation,
so their scenarios and scoring are frozen byte for byte
([`tests/test_frozen_contract.py`](../tests/test_frozen_contract.py)).
`apt_campaign` still reads from the original generators, now copied to
[`scenarios/v1/`](../scenarios/v1/). Both tasks keep the leak, and the table
above shows it. Fix them in a new task version after the external evaluation.

## The guard

[`tests/test_shortcuts.py`](../tests/test_shortcuts.py) runs on every push. For
every task except the two frozen ones it fails if:

- the `severity` or `keyword` probe scores more than 0.60 of the oracle,
- either probe's label accuracy beats the majority-class rate by more than 10 points,
- the learned card probe beats the majority-class rate by more than 10 points,
- one constant answer is right on more than 85% of a multi-alert queue,
- a single-alert task is an attack on fewer than 30% or more than 75% of seeds.
