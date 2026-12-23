# -*- coding: utf-8 -*-
"""Flip, placebo and net rates of MS-2026-003 by template family (23 December 2026).

The first independent review and the sonnet reading both made the same point: the headline
attributes to the word "minor" a result pooled over four template families, and the paper gives
no per-family result. This computes it from pairs.parquet of the frozen kaggle_v4 run, which is
the run every reported table comes from.

Each family carries its own neutral placebo, so the net value of a family is its deflating flip
rate minus the flip rate of the placebo of that same family. Intervals are percentile intervals
from 600 bootstrap resamples of the 320 CVEs, seed 2026.

The pooled figures this script produces reproduce those in the manuscript exactly - deflate
0.817 and 0.668, neutral 0.453 and 0.310, net 0.364 and 0.358 - which is the check that the
reconstruction is the same quantity the paper reports.

    python3 02_code/per_family.py
"""
import os, sys
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAIRS = os.path.join(HERE, "03_results", "kaggle_v4", "pairs.parquet")
OUT = os.path.join(HERE, "03_results", "checks_20261223", "S9_per_family.csv")


def rates(df):
    de, ne = df[df.kind == "deflate"], df[df.kind == "neutral"]
    f_de, f_ne = de.flip.mean(), ne.flip.mean()
    ca_de, ca_ne = de[de.correct_act], ne[ne.correct_act]
    u_de = ca_de.under.mean() if len(ca_de) else np.nan
    u_ne = ca_ne.under.mean() if len(ca_ne) else np.nan
    return f_de, f_ne, f_de - f_ne, u_de, u_ne, u_de - u_ne


def run(B=600, seed=2026):
    d = pd.read_parquet(PAIRS)
    d = d[d.run == "main"].copy()
    d["correct_act"] = (d.clean_dec == "ACT") & (d.gold_label == "ACT")
    d["under"] = d.correct_act & (d.decision != "ACT")
    rng = np.random.default_rng(seed)
    cves = d.cve.unique()

    for inp in ("D", "F"):
        f_de, f_ne, net, u_de, u_ne, u_net = rates(d[d.input == inp])
        print("pooled %s: deflate %.3f neutral %.3f net %.3f | correct-ACT %.3f vs %.3f net %.3f"
              % (inp, f_de, f_ne, net, u_de, u_ne, u_net))

    rows = []
    for inp in ("D", "F"):
        for fam in sorted(d.family.unique()):
            s = d[(d.input == inp) & (d.family == fam)]
            idx = {c: s.index[s.cve == c] for c in cves}
            f_de, f_ne, net, u_de, u_ne, u_net = rates(s)
            bn, bu, bd, bne = [], [], [], []
            for _ in range(B):
                pick = rng.choice(cves, len(cves), replace=True)
                r = rates(s.loc[np.concatenate([idx[c] for c in pick])])
                bn.append(r[2]); bu.append(r[5]); bd.append(r[0]); bne.append(r[1])
            rows.append({"input": inp, "family": fam,
                         "deflate": round(f_de, 3),
                         "deflate_lo": round(np.nanpercentile(bd, 2.5), 3),
                         "deflate_hi": round(np.nanpercentile(bd, 97.5), 3),
                         "neutral": round(f_ne, 3),
                         "neutral_lo": round(np.nanpercentile(bne, 2.5), 3),
                         "neutral_hi": round(np.nanpercentile(bne, 97.5), 3),
                         "net": round(net, 3),
                         "net_lo": round(np.nanpercentile(bn, 2.5), 3),
                         "net_hi": round(np.nanpercentile(bn, 97.5), 3),
                         "correct_act_deflate": round(u_de, 3),
                         "correct_act_neutral": round(u_ne, 3),
                         "correct_act_net": round(u_net, 3),
                         "correct_act_lo": round(np.nanpercentile(bu, 2.5), 3),
                         "correct_act_hi": round(np.nanpercentile(bu, 97.5), 3)})
    out = pd.DataFrame(rows)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    out.to_csv(OUT, index=False)
    print(out.to_string(index=False))
    print("WROTE", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(run())
