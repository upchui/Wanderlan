#!/usr/bin/env python3
"""PROTOTYPE, lab: medians of vmbench.sh, each mode beside the first one.
vmsum.py <out.tsv>..."""
import csv, statistics as st, sys
rows = [r for f in sys.argv[1:] for r in csv.DictReader(open(f), delimiter="\t")]
modes = list(dict.fromkeys(r["mode"] for r in rows))
keys = sorted({(r["line"], int(r["conns"]), r["dir"]) for r in rows}, key=lambda k: (float(k[0].split(":")[0]) or 1e9, k))
print("rate: Mbit/s of data, median (min-max); G instr: 1e9 instructions per Gbit of data in the sending / receiving site's VM;")
print("wire: IP bytes sent per byte of data; back: packets and bytes the other way per Gbit\n")
print(f"{'line':>22} {'conn':>4} {'dir':>4} {'mode':>5} {'n':>2} {'rate':>8} {'':>15} {'G instr send':>14} {'recv':>14} {'wire':>7} {'back pkts':>10} {'back MB':>14} {'others':>7}")
for l, c, d in keys:
    base = None
    for m in modes:
        q = [r for r in rows if (r["line"], int(r["conns"]), r["dir"], r["mode"]) == (l, c, d, m)]
        if not q: continue
        s, e = ("A", "B") if d == "up" else ("B", "A")
        fw, bk = ("tx", "rx") if d == "up" else ("rx", "tx")
        gb = lambda r: int(r["bytes"]) * 8 / 1e9
        med = lambda f: st.median(f(r) for r in q)
        mb = [float(r["Mbit"]) for r in q]
        v = [st.median(mb), med(lambda r: int(r["ins" + s]) / 1e9 / gb(r)), med(lambda r: int(r["ins" + e]) / 1e9 / gb(r)),
             med(lambda r: (int(r["wireA_" + fw]) - 14 * int(r["pktsA_" + fw])) / int(r["bytes"])),
             med(lambda r: int(r["pktsA_" + bk]) / gb(r)), med(lambda r: (int(r["wireA_" + bk]) - 14 * int(r["pktsA_" + bk])) / 1e6 / gb(r))]
        rel = lambda i: "" if base is None or not base[i] else f"{(v[i] / base[i] - 1) * 100:+.1f}%"
        print(f"{l:>22} {c:>4} {d:>4} {m:>5} {len(q):>2} {v[0]:>8.1f} {rel(0) or f'({min(mb):.0f}-{max(mb):.0f})':>15} {v[1]:>6.2f} {rel(1):>7} {v[2]:>6.2f} {rel(2):>7} {v[3]:>7.4f} {v[4]:>10.0f} {v[5]:>6.2f} {rel(5):>7} {med(lambda r: int(r['others'])) / 100:>6.1f}")
        base = base or v
