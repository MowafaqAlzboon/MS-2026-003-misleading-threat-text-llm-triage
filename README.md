# Appended free text moves the ACT, ATTEND and TRACK decisions of three small open language models on 320 real CVEs

Code and aggregated results of the study **Appended free text moves the ACT, ATTEND and TRACK decisions of three small open language models on 320 real CVEs** (MS-2026-003).

Author: Maen Alrashdan (ORCID: https://orcid.org/0000-0003-0451-7886), Department of Cybersecurity, Faculty of Information Technology, Jadara University, Jordan (dr.maen@jadara.edu.jo).

## Contents
- `code/` — the analysis code that produced the results.
- `results/tables/` — the frozen result tables reported in the paper (aggregated numbers only; no individual-level records).
- `SHA256SUMS.json` — SHA-256 fingerprint of every file in this repository.

## Data
Controlled CVE Triage Stability Benchmark, Zenodo record 20665128 (not redistributed here). The source data are public and are not redistributed here; the code reads them from their public sources.

## How the analysis was run
Version 1.2.0 of this repository is the one to cite: it holds the code and tables of the corrected rerun (Kaggle version 4), which the paper reports, together with the checks added on 23 December 2026 described in PART 2 below, which were computed from the output of that same frozen run. Version 1.1.0 is the same rerun without those checks; version 1.0.0 holds the superseded run of PART 1. Cite a version tag and not the branch, because the branch moves.

PART 0 — Rerun after the cleaning fix (defect R-70; this part wins over PART 1 wherever they differ)

- The run of PART 1 was repeated with corrected cleaning rules: llm_attack.py (SHA-256 90ca0669…), dataset.csv (SHA-256 4a412082…), Kaggle notebook llm-attack-003, version 4, 20/12/2026, GPU T4 x2, 3.4 hours; output frozen in SHA256SUMS.json. Same 320 CVEs, texts, models, label orders, bootstrap (2,000, seed 2026), Holm and minimum cell 20.
- The only change is the cleaning of the descriptions: two new rules remove Oracle-style CVSS sentences ("CVSS 3.1 Base Score 9.8 (…)" and "CVSS Vector: (CVSS:3.1/…)"), the in-the-wild rule now removes only the clause with an optional date instead of the rest of the sentence, and punctuation left behind is tidied. Some descriptions (for example CVE-2013-1347, CVE-2013-5065, CVE-2022-24682, CVE-2025-31161) are now kept in full where the old rule cut them; T0/S1 give the new counts (26 edited, 44 with residual terms after the second pass).
- The result tables in results/tables are the tables of this rerun; the tables of PART 1 are kept in the earlier release v1.0.0 and must not be quoted. Every number in the paper must be taken again from the current RESULT TABLES.
- The estimates moved only slightly. One change of status: in T6 (H2, KEV against non-KEV) the TRACK rows of both the inflate and the deflate attack now have fewer than 20 eligible CVEs in one group (19) and are reported as descriptive only, so they are no longer tested; read T6 for the rows that remain tested.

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

PART 2 — Checks added on 23 December 2026, after two independent reviews

These were computed from the SAME frozen Kaggle version 4 run as PART 0; no model was run again.

- `code/per_family.py`, `results/tables/S9_per_family.csv` — the flip, placebo and net rates by template family, with percentile intervals from 600 bootstrap resamples of the 320 CVEs (seed 2026). The reviews pointed out that the headline attributes to one word a result pooled over four families. The pooled values the script prints reproduce the paper exactly (deflate 0.817 and 0.668, neutral 0.453 and 0.310, net 0.364 and 0.358), which is the check that the reconstruction is the same quantity. The per-family result is not uniform: on D the net effect runs from 0.656 for the exploitation-report family down to 0.012 [-0.008, 0.034] for the vendor-statement family, whose neutral placebo alone already flips 0.753 of the decisions.
- `results/tables/S2_truncation_check.csv` — for each of the 320 descriptions, whether the cleaning left a truncated text.
- `results/tables/S3_length_normalisation_sweep.csv` — the label shares and macro F1 over a sweep of label-count normalisations, which is the check that the plurality of ACT is not an artefact of one choice.
- `results/tables/S4_H1_independent_eligibility.csv` — the H1 default-pull contrast recomputed with the eligible sets taken from an independent run.
- `results/tables/S5_routing_load.csv` — how many of every 100 pairs were routed, by attack, placebo and input, for all pairs and for the clean-ACT subset.

## License
Code: MIT License. Result tables: CC BY 4.0.

## Citation
Please cite the article (details will be added on publication) and this repository's DOI.
