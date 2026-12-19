#!/usr/bin/env python3
"""PROTOTYPE, lab: medians of TEST=feel vmbench.sh: vmfeel.py <out.tsv>..."""
import csv, statistics as st, sys
rows = [r for f in sys.argv[1:] for r in csv.DictReader(open(f), delimiter="\t")]
modes = list(dict.fromkeys(r["mode"] for r in rows))
unit = dict(rate="Mbit/s", first="MB in the first second", ping50="ms", ping95="ms")
for k in sorted({(r["line"], r["test"], r["conns"], r["dir"]) for r in rows}, key=lambda k: (k[1], k[0], k[2], k[3])):
    out, base = [], None
    for m in modes:
        v = [float(r["value"]) for r in rows if (r["line"], r["test"], r["conns"], r["dir"], r["mode"]) == (*k, m)]
        bad = sum(x <= 0 for x in v)
        v = [x for x in v if x > 0]
        if not v:
            continue
        x = st.median(v)
        out.append(f"{m} {x:9.2f} ({min(v):.1f}-{max(v):.1f}, n {len(v)}{f', {bad} without a value' if bad else ''})" + ("" if base is None else f" {(x / base - 1) * 100:+.1f}%"))
        base = base or x
    print(f"{k[1]:>7} {k[0]:>20} {k[2]}x {k[3]:>4} | " + " | ".join(out) + f" | {unit[k[1]]}")
