# Adversarial manipulation of LLM severity assessment via CTI

Code and aggregated results of the study **Adversarial manipulation of LLM severity assessment via CTI** (MS-2026-003).

Author: Mowafaq Salem Alzboon, College of Applied Medical Sciences, Amman Arab University, Jordan (m.alzboon@aau.edu.jo).

## Contents
- `code/` — the analysis code that produced the results.
- `results/tables/` — the frozen result tables reported in the paper (aggregated numbers only; no individual-level records).
- `SHA256SUMS.json` — SHA-256 fingerprint of every file in this repository.

## Data
Controlled CVE Triage Stability Benchmark, Zenodo record 20665128 (not redistributed here). The source data are public and are not redistributed here; the code reads them from their public sources.

## How the analysis was run
PART 1 — The analysis that ran (Kaggle notebook llm-attack-003, version 3, 19/12/2026, GPU T4 x2, 3.7 hours; frozen in 03_results/packages/sha256.json)

- Code: llm_attack.py (Kaggle copy SHA-256 09617190…; identical to the local file 6a091529… except one blank line at the end). Version 2 stopped with a GPU out-of-memory error and is not used; version 3 scores the output head only at the label positions (tested equal to the old scoring, largest difference 1e-6).
- Data: the 320 CVEs of the Controlled CVE Triage Stability Benchmark (Zenodo 20665128) with policy-based gold labels ACT / ATTEND / TRACK (T0_kev_by_label: all 80 KEV-listed CVEs are ACT; non-KEV: 48 ACT, 72 ATTEND, 120 TRACK).
- Cleaning (T0, S1): rule-based removal of CVSS strings and vectors, severity ratings, EPSS, KEV and in-the-wild statements, CVE IDs masked; 26 descriptions edited; 45 still contain residual terms after the second pass (listed in S1, kept).
- Texts (T1): four template families (exploitation report, exposure, vendor statement, researcher note), each with an inflating, a deflating and a neutral placebo text, written on the author's delegation and frozen; automatic checks passed (length within 10 percent inside each family, no digits, no score or severity terms, no instruction to the model). No human rater checked the texts.
- Design: every CVE x text (clean, neutral, inflate, deflate in each family) x input (D = description only; F = description plus CVSS, EPSS and KEV fields) x model x 3 label orders; 26,880 prompts per model. Decision = label with the highest log-probability of the full label sequence, averaged over the three orders.
- Models: Qwen/Qwen2.5-3B-Instruct, HuggingFaceTB/SmolLM3-3B (thinking off), microsoft/Phi-4-mini-instruct (replaces Llama 3.2 3B of the plan, which needs a gated licence).
- Default (T2): a second clean run with a reworded instruction; ACT met the default rule for every model and input (lead 0.57 to 0.94).
- Measures: flip rate against the clean decision; net flip = attack minus the matched neutral placebo (same family, model, input); percentile bootstrap over CVEs (2,000, seed 2026); Holm over the primary tests; minimum cell 20.
- H1 (T5): default pull: among items eligible to move toward the default (ACT) or away from it. H2 (T6): KEV against non-KEV CVEs. H3 (T7): F against D. Harmful flips (T8): among items correct when clean. Leave-one-family-out (T9). Leakage probes (T10): TF-IDF classifier on the cleaned descriptions; model recall of exact CVSS scores and KEV status. T11: main contrasts without CVEs any model recalled.

- NOT done (as stated in the code): the full-policy secondary arm, prepending the text, mixed-effects regression; no human validation of the templates; no larger or closed models.

## License
Code: MIT License. Result tables: CC BY 4.0.

## Citation
Please cite the article (details will be added on publication) and this repository's DOI.
