"""Synthetic records only. Run locally with python3 -B test_compare.py."""
import unittest

from compare import BASE, compare, plan

CANDIDATE = "1" * 40


def rows():
    return [dict(w, ok=True, fresh=True, active=[4, 4], agreed=[4, 4], fixed=[4, 4],
                 splits_delta=2, failed_delta=0, plain_delta=0, relayed=True,
                 floor_us=[20100, 20200], aim_us=[38100, 38400], seconds=20,
                 rx_bytes=2**28, clk_tck=250, idle_busy_ticks=25, busy_ticks=1050,
                 idle_seconds=10, steal_ticks=0, ping_ms={"12": [30] * 400, "21": [31] * 400})
            for w in plan(CANDIDATE)]


class Compare(unittest.TestCase):
    def test_equal(self):
        report = compare(rows(), CANDIDATE)
        self.assertEqual(report["stop"], [])
        self.assertEqual(report["windows"][0]["cpu_ms_gib"], 16000)
        self.assertAlmostEqual(report["windows"][0]["mbit_s"], 107.3741824)

    def test_one_way_and_boundary(self):
        runs = rows()
        for row in runs:
            if row["data"] == "21" and row["revision"] != BASE:
                row["ping_ms"]["12"] = [35.001] * 400
                row["ping_ms"]["21"] = [36] * 400
                row["busy_ticks"] += 31
        self.assertEqual(set(compare(runs, CANDIDATE)["stop"]), {"21/p50_12_ms", "21/cpu_pct"})

    def test_no_partial_pairs(self):
        for bad in (rows()[:-1], rows()[::-1]):
            with self.assertRaises(ValueError):
                compare(bad, CANDIDATE)
        for key, bad in (("revision", "2" * 40), ("ok", False), ("fixed", [4, 8]),
                         ("floor_us", [100, 20100]), ("rx_bytes", 0), ("relayed", False),
                         ("failed_delta", 1), ("ping_ms", {"12": [30] * 399})):
            runs = rows()
            runs[0][key] = bad
            with self.assertRaises(ValueError, msg=key):
                compare(runs, CANDIDATE)

    def test_throughput_and_tail(self):
        runs = rows()
        for row in runs:
            if row["data"] == "12" and row["revision"] != BASE:
                row["rx_bytes"] *= .96
                row["busy_ticks"] -= 40
                row["ping_ms"]["21"][-41:] = [42] * 41
        self.assertEqual(set(compare(runs, CANDIDATE)["stop"]), {"12/rate_drop_pct", "12/p90_21_ms"})


if __name__ == "__main__":
    unittest.main()
