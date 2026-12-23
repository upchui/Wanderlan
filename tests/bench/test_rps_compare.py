"""Synthetic records only. No sockets, clocks, sysfs or subprocesses."""

import copy
import json
import sys
import unittest

from rps_compare import compare, evaluate


def trial(mode="auto", cores=(0, 1), rate=98, path="transport"):
    queues = {"transport": "eth0/rx-0", "trunk": "eth1/rx-0", "tunnel": "vx0/rx-0"}
    values = {q: "0" for q in queues.values()}
    if mode != "off":
        bits = sum(1 << c for c in cores)
        words = []
        while bits:
            words.append(f"{bits & 0xffffffff:08x}")
            bits >>= 32
        values[queues[path]] = ",".join(reversed(words)).lstrip("0")
    return {
        "case": "second burst", "mode": mode, "path": path, "cores": list(cores),
        "start_ms": 1000, "ping_ms": [2, 1, None, 6, 3], "queues": queues,
        "masks": [[t, values.copy()] for t in (500, 1000, 2000, 3000, 3500)],
        "conditions": [
            {"ms": [500, 1000], "phase": "gap", "limit_bps": 100_000_000,
             "offered_bps": 0, "external": {}},
            {"ms": [1000, 3000], "phase": "burst", "limit_bps": 100_000_000,
             "offered_bps": "saturated", "external": {}},
        ],
        "load": [[1000 + k * 1000, [[10 * k, 0, 0, 80 * k, 0, 0, 10 * k, 0] for _ in cores],
                  10000 * k, 12_500_000 * k] for k in range(3)],
        "iperf": {
            "start": {"test_start": {"protocol": "TCP", "num_streams": 1,
                                     "reverse": 0, "duration": 2, "blksize": 131072}},
            "end": {"sum_sent": {"bits_per_second": 200e6},
                    "sum_received": {"seconds": 2, "bits_per_second": rate * 1e6},
                    "streams": [{"sender": {"socket": 5, "retransmits": 7},
                                 "receiver": {"bits_per_second": rate * 1e6}}]},
        },
    }


def udp(reverse):
    case = trial()
    iperf = case["iperf"]
    iperf["start"]["test_start"].update(protocol="UDP", reverse=reverse, blksize=1472)
    iperf["end"]["sum_received"].update(lost_packets=2, packets=100)
    iperf["end"]["streams"] = [{"udp": {"sender": not reverse,
                                         "out_of_order": 5 if reverse else 0}}]
    return case


class Comparison(unittest.TestCase):
    def test_same_case_different_sender_limit_or_unknown_conditions(self):
        runs = [trial(m, rate=r) for m, r in (("off", 95), ("on", 98), ("auto", 65))]
        for run, cap in zip(runs, (100, 100, 65)):
            run["conditions"][1]["limit_bps"] = cap * 1_000_000
        result, = compare(runs)
        self.assertIn("different limit_bps history", result["comparison_issues"])
        self.assertIsNone(result["auto_vs_faster_fixed_pct"])
        for run in runs:
            run["limit_bps"] = run.pop("conditions")[1]["limit_bps"]
            del run["load"]
        result, = compare(runs)
        self.assertIsNone(result["auto_vs_faster_fixed_pct"])
        self.assertEqual([r["receiver_mbps"] for r in result["trials"].values()], [95, 98, 65])
        self.assertIn("missing trial conditions", result["trials"]["on"]["issues"])

    def test_equal_edges_do_not_hide_a_different_or_missing_middle(self):
        for field, value in (("phase", "tail"), ("limit_bps", 65_000_000),
                             ("offered_bps", 90_000_000), ("external", {"workers": 2})):
            case = trial()
            lead, burst = case["conditions"]
            middle = dict(burst, ms=[1500, 2500])
            case["conditions"] = [lead, dict(burst, ms=[1000, 1500]), middle,
                                  dict(burst, ms=[2500, 3000])]
            for replacement in (value, None):
                middle[field] = replacement
                result, = compare([case, trial("on"), trial("off")])
                self.assertIsNone(result["auto_vs_faster_fixed_pct"])
                if replacement is not None:
                    self.assertIn(f"different {field} history", result["comparison_issues"])
                else:
                    self.assertEqual(len(result["trials"]["auto"]["conditions"]), 3)

    def test_unknown_initial_state_gaps_and_missing_end_prevent_ranking(self):
        for start, end in ((None, 3000), (1001, 3000), (999, 3000), (1000, 2999)):
            runs = [trial(m) for m in ("auto", "on", "off")]
            for run in runs:
                if start is None:
                    del run["conditions"][0]
                else:
                    run["conditions"][1]["ms"] = [start, end]
            result, = compare(runs)
            self.assertIsNone(result["auto_vs_faster_fixed_pct"])
            self.assertTrue(result["trials"]["auto"]["issues"])

    def test_relative_schedule_is_independent_of_sample_splits_and_measured_load(self):
        case = trial()
        lead, burst = case["conditions"]
        case["start_ms"] += 5000
        case["conditions"] = [dict(lead, ms=[5500, 6000]), dict(burst, ms=[6000, 7300]),
                              dict(burst, ms=[7300, 8100])]
        for row in case["load"] + case["masks"]:
            row[0] += 5000
        case["load"][-1][1][0][6] += 90
        case["load"][-1][2] += 1234
        result, = compare([case, trial("on", rate=100), trial("off")])
        self.assertEqual(result["auto_vs_faster_fixed_pct"], -2)
        self.assertEqual(result["trials"]["auto"]["conditions"][-1]["ms"], [7300, 8000])

    def test_explicit_no_limit_and_known_offer_are_required_even_if_all_match(self):
        runs = [trial(m) for m in ("auto", "on", "off")]
        for limit, offer, expected in (("unlimited", 120_000_000, 0), (0, 120_000_000, None),
                                       ("unlimited", 0, None), ("unlimited", None, None)):
            for run in runs:
                run["conditions"][1].update(limit_bps=limit, offered_bps=offer)
            result, = compare(runs)
            self.assertEqual(result["auto_vs_faster_fixed_pct"], expected)

    def test_partial_cpu_rx_evidence_keeps_only_whole_deltas(self):
        case = trial()
        del case["load"][0]
        result, = compare([case, trial("on"), trial("off")])
        self.assertIsNone(result["auto_vs_faster_fixed_pct"])
        self.assertEqual([s["ms"] for s in result["trials"]["auto"]["load"]], [[2000, 3000]])
        case["load"][1][0] = 5100
        self.assertIn("gap in CPU/RX samples", evaluate(case)[1]["issues"])

    def test_fixed_pair_and_auto_use_received_rate(self):
        for cores in ((0, 1), (0, 1, 2, 3)):
            for path in ("transport", "trunk", "tunnel"):
                runs = [trial(m, cores, rate, path)
                        for m, rate in (("auto", 98), ("on", 100), ("off", 94))]
                result, = compare(runs)
                self.assertEqual(result["auto_vs_faster_fixed_pct"], -2)
                auto = result["trials"]["auto"]
                self.assertEqual(auto["steering"]["effective"], "on")
                self.assertEqual(auto["flows"][5]["receiver_mbps"], 98)
                self.assertEqual(auto["ping"], {"received": 4, "lost": 1,
                                                "median_ms": 2.5, "p99_ms": 6})
                self.assertEqual(result["trials"]["off"]["steering"]["effective"], "off")

    def test_faster_fixed_can_be_off_and_auto_can_stay_off(self):
        automatic = trial("off", rate=99)
        automatic["mode"] = "auto"
        result, = compare([automatic, trial("on", rate=70), trial("off", rate=100)])
        self.assertEqual(result["auto_vs_faster_fixed_pct"], -1)
        self.assertEqual(result["trials"]["auto"]["steering"]["effective"], "off")

    def test_core_count_and_direction_stay_separate(self):
        up = trial("on")
        up["iperf"]["start"]["test_start"]["reverse"] = 1
        results = list(compare([trial(), trial("off", (0, 1, 2, 3)), up]))
        self.assertEqual(len(results), 3)
        self.assertTrue(all(x["auto_vs_faster_fixed_pct"] is None for x in results))
        with self.assertRaisesRegex(ValueError, "duplicate mode"):
            list(compare([trial(), trial()]))

    def test_even_a_short_observed_change_excludes_the_comparison(self):
        auto = trial()
        auto["masks"][2][1]["eth0/rx-0"] = "0"
        result, = compare([auto, trial("off"), trial("on")])
        changes = result["trials"]["auto"]["steering"]["changes"]
        self.assertEqual([x["ms"] for x in changes], [[1000, 2000], [2000, 3000]])
        self.assertEqual([x["when"] for x in changes], ["during", "during"])
        self.assertIsNone(result["auto_vs_faster_fixed_pct"])

    def test_idle_change_and_uncertain_boundary(self):
        case = trial()
        case["masks"][0][1]["eth0/rx-0"] = "0"
        report = evaluate(case)[1]
        self.assertEqual(report["steering"]["changes"][0]["when"], "outside")
        self.assertFalse(report["issues"])
        del case["masks"][1]
        report = evaluate(case)[1]
        self.assertEqual(report["steering"]["changes"][0]["when"], "boundary")
        self.assertTrue(report["issues"])

    def test_incomplete_windows_and_no_ping_do_not_rank(self):
        case = trial()
        case["ping_ms"] = [None, None]
        case["iperf"]["end"]["sum_received"]["seconds"] = 1.75
        summary, = compare([case, trial("on"), trial("off")])
        report = summary["trials"]["auto"]
        self.assertIsNone(summary["auto_vs_faster_fixed_pct"])
        self.assertIsNone(report["ping"]["median_ms"])
        self.assertEqual(report["issues"], ["short receiver window", "no ping replies"])

    def test_missing_or_unexpected_masks_never_pass_as_fixed_on(self):
        case = trial("on")
        case["masks"] = [case["masks"][0], case["masks"][-1]]
        self.assertIn("mask sampling gap over 2 s", evaluate(case)[1]["issues"])
        self.assertIn("no mask sample inside the transfer", evaluate(case)[1]["issues"])
        case = trial("on")
        del case["masks"][:2]
        self.assertIsNone(evaluate(case)[1]["steering"]["effective"])
        for q, value in (("eth0/rx-0", "1"), ("eth0/rx-0", "0"), ("vx0/rx-0", "3")):
            case = trial("on")
            for _, row in case["masks"]:
                row[q] = value
            self.assertTrue(evaluate(case)[1]["issues"])
        del case["masks"][0][1]["eth1/rx-0"]
        with self.assertRaisesRegex(ValueError, "missing queue"):
            evaluate(case)

    def test_non_contiguous_usable_cores_and_padded_words(self):
        case = trial("on", (0, 33))
        case["masks"][2][1]["eth0/rx-0"] = "00000002,00000001"
        self.assertFalse(evaluate(case)[1]["issues"])

    def test_receiver_order_and_loss_are_separate(self):
        self.assertEqual(evaluate(udp(1))[1]["udp"], {
            "out_of_order": 5, "lost": 2, "receiver_counter": 100})
        case = udp(0)
        self.assertIsNone(evaluate(case)[1]["udp"]["out_of_order"])
        case["iperf"]["server_output_text"] = (
            "[  5]  0.0-2.0 sec  4 datagrams received out-of-order\n"
            "[SUM]  0.0-2.0 sec  17 datagrams received out-of-order\n")
        case["iperf"]["server_output_json"] = {"intervals": []}
        self.assertEqual(evaluate(case)[1]["udp"]["out_of_order"], 17)
        case["iperf"]["server_output_json"] = udp(1)["iperf"]
        case["iperf"]["server_output_json"]["end"]["streams"][0]["udp"]["out_of_order"] = 0
        self.assertEqual(evaluate(case)[1]["udp"]["out_of_order"], 0)

    def test_udp_changes_keep_only_covered_receiver_intervals_and_separate_totals(self):
        for reverse in (0, 1):
            case = udp(reverse)
            case["masks"][2][1]["eth0/rx-0"] = "0"
            rx = case["iperf"]
            if not reverse:
                rx["server_output_json"] = udp(1)["iperf"]
                rx = rx["server_output_json"]
            rx["intervals"] = [
                {"sum": {"sender": False, "start": 0, "end": 0.5,
                         "lost_packets": 2, "out_of_order": 3}},
                {"sum": {"sender": False, "start": 0.5, "end": 1.5, "out_of_order": 2}},
                {"sum": {"sender": False, "start": 1.5, "end": 2, "lost_packets": -1}},
            ]
            report = evaluate(case)[1]
            self.assertIn("mask changed during", report["issues"])
            self.assertEqual(report["udp"], {"lost": 2, "out_of_order": 5,
                                              "receiver_counter": 100})
            first, second = report["steering"]["changes"]
            self.assertEqual(first["udp_intervals"], [
                {"ms": [1000, 1500], "lost": 2, "out_of_order": 3}])
            self.assertEqual(second["udp_intervals"], [
                {"ms": [2500, 3000], "lost": -1, "out_of_order": None}])
            case["iperf"]["start"]["test_start"]["omit"] = 1
            self.assertEqual(evaluate(case)[1]["steering"]["changes"][0]["udp_intervals"], [])

    def test_per_socket_deltas_are_never_imputed_from_host_totals(self):
        case = trial()
        case["host"] = {"TcpRetransSegs": 791, "TcpExtTCPDSACKRecv": 422}
        start = {"tuple": "ns0/flow1", "cookie": "c1", "ms": 1010,
                 "tcpi_total_retrans": 11, "tcpi_dsack_dups": 7}
        end = dict(start, ms=2990, tcpi_total_retrans=14, tcpi_dsack_dups=9)
        pair = {"stream": 5, "leg": "sender", "before": start, "after": end}
        case["tcp_info"] = [pair]
        case["iperf"]["start"]["test_start"]["num_streams"] = 2
        case["masks"].insert(2, [1500, dict(case["masks"][1][1])])
        case["masks"][2][1]["eth0/rx-0"] = "0"
        second = copy.deepcopy(case["iperf"]["end"]["streams"][0])
        second["sender"] = {"socket": 6}
        case["iperf"]["end"]["streams"].append(second)
        flows = evaluate(case)[1]["flows"]
        self.assertEqual(flows[5]["sender_retransmits"], 7)
        self.assertEqual(flows[5]["sockets"][0]["tcpi_total_retrans"], 3)
        self.assertEqual(flows[5]["sockets"][0]["tcpi_dsack_dups"], 2)
        # (1000, 1500] crosses the socket's first sample. Only (1500, 2000]
        # falls wholly between its two observations.
        self.assertEqual(flows[5]["sockets"][0]["mask_changes_ms"], [[1500, 2000]])
        self.assertIsNone(flows[5]["sockets"][0]["dsack_acks"])
        self.assertIsNone(flows[6]["sender_retransmits"])
        self.assertEqual(flows[6]["sockets"], [])
        for bad in ({"cookie": "c2"}, {"tuple": "other"}, {"ms": 3001},
                    {"tcpi_total_retrans": 1}):
            case["tcp_info"] = [dict(pair, after=dict(end, **bad))]
            with self.assertRaises(ValueError):
                evaluate(case)
        case["tcp_info"] = [pair, dict(pair, stream=6)]
        with self.assertRaisesRegex(ValueError, "assigned twice"):
            evaluate(case)

    def test_load_is_from_the_same_interval_and_each_usable_cpu(self):
        for n in (2, 4):
            case = trial(cores=range(n))
            first = [[0] * 8 for _ in range(n)]
            last = [[5, 0, 0, 5, 0, 0, 90, 0]] + [[20, 0, 0, 80, 0, 0, 0, 0]] * (n - 1)
            case["load"] = [[1000, first, 3, 5], [3000, last, 40003, 62500005]]
            interval, = evaluate(case)[1]["load"]
            self.assertEqual(interval["rx_mbps"], 250)
            self.assertEqual(interval["rx_pps"], 20000)
            self.assertEqual(interval["cpu_pct"][0], {"busy": 95, "softirq": 90, "steal": 0})
            self.assertEqual(interval["cpu_pct"][n - 1]["busy"], 20)
            case["load"][1][2] = 2
            with self.assertRaisesRegex(ValueError, "RX counter reset"):
                evaluate(case)


if __name__ == "__main__":
    if sys.argv[1:] == ["--examples"]:
        for cores in ((0, 1), (0, 1, 2, 3)):
            for mode, rate in (("auto", 98), ("on", 100), ("off", 94)):
                print(json.dumps(trial(mode, cores, rate)))
    else:
        unittest.main()
