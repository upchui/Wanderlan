"""Read a fixed-four comparison from disk. No measurement or runner calls."""
import argparse
import json
from math import ceil, isfinite
from pathlib import Path
import re
from statistics import median

BASE = "94ff1821e68a983d37bf34445928b7af8c295456"
WAYS = ("12", "21")
LIMITS = {"cpu_pct": 3, "rate_drop_pct": 3, "p50_12_ms": 5, "p50_21_ms": 5,
          "p90_12_ms": 10, "p90_21_ms": 10}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plan(candidate):
    require(candidate != BASE and re.fullmatch("[0-9a-f]{40}", candidate),
            "supply the full, distinct candidate revision")
    for n in range(1, 4):
        for way in WAYS:
            pair = (BASE, candidate)
            if (n % 2 == 0) != (way == "21"):
                pair = pair[::-1]
            for rev in pair:
                yield {"round": n, "data": way, "revision": rev}


def positive(x):
    return type(x) in (float, int) and isfinite(x) and x > 0


def sample(row):
    require(row["ok"] is True and row["fresh"] is True, "failed run or stale state")
    require(row["active"] == row["agreed"] == [4, 4] and row["fixed"] == [4, 4],
            "four fixed active lanes required at both ends")
    require(row["splits_delta"] >= 2 and row["failed_delta"] == 0
            and row["plain_delta"] == 0 and row["relayed"] is True,
            "unverified split, plain fallback or reset")
    for key in ("floor_us", "aim_us"):
        values = row[key]
        require(len(values) == 2 and all(map(positive, values)), "missing " + key)
    require(all(18000 <= x <= 25000 for x in row["floor_us"]), "unexpected RTT floor")
    secs, payload = row["seconds"], row["rx_bytes"]
    require(positive(secs) and abs(secs - 20) <= 0.1 and positive(payload),
            "wrong interval or no receiver payload")
    hz, idle, busy = row["clk_tck"], row["idle_busy_ticks"], row["busy_ticks"]
    require(all(map(positive, (hz, busy))) and type(idle) is int and idle >= 0
            and row["idle_seconds"] == 10 and row["steal_ticks"] == 0,
            "invalid CPU baseline, counters or steal")
    cpu_ms = 1000 * (busy - idle * secs / 10) / hz
    require(positive(cpu_ms), "no CPU above idle")
    metrics = {"cpu_ms_gib": cpu_ms * 2**30 / payload, "mbit_s": 8 * payload / secs / 1e6,
               "gross_ms_gib": 1000 * busy / hz * 2**30 / payload}
    for way in WAYS:
        p = row["ping_ms"][way]
        require(type(p) is list and len(p) == 400 and all(map(positive, p)),
                "lost or missing ping " + way)
        metrics["p50_" + way + "_ms"] = median(p)
        metrics["p90_" + way + "_ms"] = sorted(p)[ceil(len(p) * .9) - 1]
    return metrics


def compare(rows, candidate):
    ordered = list(plan(candidate))
    require(len(rows) == len(ordered), "need all 12 windows")
    pairs = {way: [] for way in WAYS}
    metrics = []
    for i, (row, want) in enumerate(zip(rows, ordered)):
        require(all(row[k] == v for k, v in want.items()), f"wrong order/build at {i + 1}")
        try:
            metrics.append(sample(row))
        except (ValueError, KeyError, TypeError) as err:
            raise ValueError(f"window {i + 1}: {err}") from err
        if i % 2:
            a, b = metrics[-2:]
            if row["revision"] == BASE:
                a, b = b, a
            delta = {"cpu_pct": 100 * (b["cpu_ms_gib"] / a["cpu_ms_gib"] - 1),
                     "rate_drop_pct": 100 * (1 - b["mbit_s"] / a["mbit_s"])}
            delta.update({k: b[k] - a[k] for k in LIMITS if k.startswith("p")})
            pairs[row["data"]].append(delta)
    report = {}
    stop = []
    for way, runs in pairs.items():
        report[way] = {}
        for key, limit in LIMITS.items():
            ds = [r[key] for r in runs]
            report[way][key] = {"paired": ds, "median": median(ds), "range": [min(ds), max(ds)]}
            if median(ds) > limit + 1e-9:
                stop.append(way + "/" + key)
    return {"windows": metrics, "directions": report, "stop": stop}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate")
    parser.add_argument("file", type=Path, nargs="?", help="omit for the ordered plan only")
    args = parser.parse_args()
    try:
        if args.file is None:
            print(json.dumps(list(plan(args.candidate)), indent=2))
            return 0
        result = compare(json.loads(args.file.read_text()), args.candidate)
        print(json.dumps(result, indent=2, allow_nan=False))
        return int(bool(result["stop"]))
    except (ValueError, TypeError, KeyError, OSError, OverflowError) as err:
        parser.error(str(err))


if __name__ == "__main__":
    raise SystemExit(main())
