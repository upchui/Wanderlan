"""Read already recorded RPS trials from JSON lines on stdin. See RPS.md."""

import json
import math
import re
import statistics
import sys
from collections import defaultdict


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def number(n):
    check(type(n) in (float, int) and math.isfinite(n) and n >= 0, "invalid number")
    return n


def counter(n):
    check(type(n) is int and n >= 0, "invalid counter")
    return n


def mask(text):
    """Linux prints cpumasks in comma-separated 32-bit words."""
    text = text.strip().lower()
    check(re.fullmatch(r"[a-f0-9]{1,8}(?:,[a-f0-9]{8})*", text), "invalid rps_cpus")
    return int(text.replace(",", ""), 16)


def steering(trial, start, end, issues):
    queues = trial["queues"]
    check(set(queues) == {"transport", "trunk", "tunnel"}, "expected all three paths")
    check(len(set(queues.values())) == 3, "use independent single-queue paths")
    target = queues[trial["path"]]
    cores = trial["cores"]
    check(len(cores) == len(set(cores)) and len(cores) in (2, 4), "expected 2 or 4 cores")
    check(all(counter(cpu) < 8192 for cpu in cores), "invalid CPU number")
    full = sum(1 << cpu for cpu in cores)
    trace = []
    for t, values in trial["masks"]:
        check(not trace or number(t) > trace[-1][0], "mask samples out of order")
        check(set(queues.values()) <= set(values), "missing queue")
        check(not trace or values.keys() == trace[0][1].keys(), "queue list changed")
        trace.append((number(t), {q: mask(m) for q, m in values.items()}))
    check(trace, "missing mask trace")
    if trace[0][0] > start or trace[-1][0] < end:
        issues.append("mask trace does not bracket the transfer")
    if not any(start < t < end for t, _ in trace):
        issues.append("no mask sample inside the transfer")

    # The change happened somewhere in (left, right]. Preserve the uncertainty
    # at a transfer boundary. Keep changes outside the window for gap analysis.
    changes = []
    for (a, old), (b, new) in zip(trace, trace[1:]):
        overlaps = a < end and b > start
        if overlaps and b - a > 2000 and "mask sampling gap over 2 s" not in issues:
            issues.append("mask sampling gap over 2 s")
        if old != new:
            when = "outside"
            if overlaps:
                when = "during" if start <= a and b <= end else "boundary"
                issues.append("mask changed " + when)
            changes.append({"ms": [a, b], "when": when,
                            "changed": {q: [f"{old[q]:x}", f"{new[q]:x}"]
                                        for q in new if old[q] != new[q]}})

    left = max((i for i, (t, _) in enumerate(trace) if t <= start), default=0)
    right = next((i for i, (t, _) in enumerate(trace) if t >= end), len(trace) - 1)
    window = trace[left:right + 1]
    observed = {q: sorted({f"{m[q]:x}" for _, m in window}) for q in trace[0][1]}
    if any(values != ["0"] for q, values in observed.items() if q != target):
        issues.append("another queue is steering")
    modes = {"0": "off", f"{full:x}": "on"}
    effective = modes.get(observed[target][0]) if len(observed[target]) == 1 else None
    if not effective or trial["mode"] not in ("auto", effective):
        issues.append("unexpected or changing target mask")
    return {"observed": observed, "changes": changes, "samples": len(window),
            "window_ms": [window[0][0], window[-1][0]],
            "effective": effective if not issues else None}


CONTROLS = ("phase", "limit_bps", "offered_bps", "external")


def conditions(trial, start, end, issues):
    """Keep only explicitly covered intervals, including the controlled lead-in."""
    spans = []
    rows = trial.get("conditions")
    if not isinstance(rows, list) or not rows:
        issues.append("missing trial conditions")
        return spans
    for index, row in enumerate(rows):
        try:
            a, b = map(number, row["ms"])
            check(a < b, "empty interval")
            if a >= end:
                continue
            check(row["phase"] in ("idle", "spike", "burst", "steady", "gap", "tail"),
                  "unknown phase")
            limit, offer = row["limit_bps"], row["offered_bps"]
            check(limit == "unlimited" or counter(limit) > 0, "unknown limit")
            if offer != "saturated":
                counter(offer)
            check(isinstance(row["external"], dict), "unknown external load")
            for name, value in row["external"].items():
                check(name, "missing external load name")
                number(value)
        except (KeyError, TypeError, ValueError):
            issues.append(f"unknown trial conditions at index {index}")
            continue
        if spans and a != spans[-1]["ms"][1]:
            issues.append("gap or overlap in trial conditions")
        spans.append({"ms": [a, min(b, end)], **{k: row[k] for k in CONTROLS}})
    if not spans or spans[0]["ms"][0] >= start:
        issues.append("missing initial conditions")
    if not spans or spans[-1]["ms"][1] < end:
        issues.append("conditions end before the receiver")
    if not any(s["offered_bps"] and s["ms"][1] > start for s in spans):
        issues.append("no offered load during transfer")
    return spans


def profile(report, field):
    """Compare change points relative to the measured start, ignoring sample splits."""
    changes = []
    for span in report["conditions"]:
        if not changes or span[field] != changes[-1][1]:
            changes.append((span["ms"][0] - report["start_ms"], span[field]))
    return changes


def load_intervals(trial, start, end, issues):
    """Keep simultaneous RX and CPU deltas. Do not combine peaks across cores."""
    data = trial.get("load") or []
    intervals = []
    for (a, old, p, size), (b, new, q, total) in zip(data, data[1:]):
        dt = number(b) - number(a)
        check(dt > 0, "load samples out of order")
        # Same maximum span as Baseline::load in tuning/passive.rs.
        if a < end and b > start and dt > 3000:
            issues.append("gap in CPU/RX samples")
            continue
        if a < start or b > end:
            continue
        packets, octets = counter(q) - counter(p), counter(total) - counter(size)
        check(min(packets, octets) >= 0, "RX counter reset")
        check(len(new) == len(old) == len(trial["cores"]), "missing CPU")
        cpus = {}
        for cpu, x, y in zip(trial["cores"], old, new):
            check(len(x) == len(y) == 8, "expected eight CPU counters")
            ticks = [counter(j) - counter(i) for i, j in zip(x, y)]
            n = sum(ticks)
            check(min(ticks) >= 0 and n, "invalid CPU delta")
            cpus[cpu] = {"busy": 100 * (n - ticks[3] - ticks[4]) / n,
                         "softirq": 100 * ticks[6] / n, "steal": 100 * ticks[7] / n}
        intervals.append({"ms": [a, b], "cpu_pct": cpus, "rx_pps": packets * 1000 / dt,
                          "rx_mbps": octets * 0.008 / dt})
    if not intervals or data[0][0] > start or data[-1][0] < end:
        issues.append("incomplete CPU/RX evidence")
    return intervals


def order(iperf, reverse, count):
    """Out-of-order at the receiver. The sending iperf often reports zero."""
    result = iperf.get("server_output_json") if not reverse else iperf
    if result:
        streams = result.get("end", {}).get("streams", [])
        values = [s["udp"].get("out_of_order") for s in streams
                  if s["udp"].get("sender") is False]
        if len(values) == count and None not in values:
            return sum(counter(v) for v in values)
    if not reverse:
        matches = re.findall(r"^\[SUM\][^\n]*?\s(\d+) datagrams received out-of-order",
                             iperf.get("server_output_text", ""), re.M)
        if len(matches) == 1:
            return int(matches[0])
    return None


def udp_changes(iperf, reverse, start, end, changes):
    """Keep receiver intervals wholly within a change bracket. Never prorate totals."""
    receiver = iperf if reverse else iperf.get("server_output_json")
    for change in changes:
        if change["when"] == "outside":
            continue
        change["udp_intervals"] = []
        if not receiver or iperf["start"]["test_start"].get("omit"):
            continue
        left, right = change["ms"]
        for interval in receiver.get("intervals", []):
            s = interval.get("sum", {})
            if s.get("sender") is not False or s.get("omitted"):
                continue
            a, b = (start + 1000 * number(s[k]) for k in ("start", "end"))
            if max(left, start) <= a < b <= min(right, end):
                # iperf can correct an earlier loss with a negative delta.
                loss, ooo = s.get("lost_packets"), s.get("out_of_order")
                check(loss is None or type(loss) is int, "invalid UDP loss delta")
                change["udp_intervals"].append({
                    "ms": [a, b], "lost": loss,
                    "out_of_order": counter(ooo) if ooo is not None else None,
                })


def tcp_flows(iperf, snapshots, start, end, changes):
    """Keep distinct relay legs and count only matched socket lifetimes."""
    flows = {}
    for entry in iperf["end"]["streams"]:
        sender = entry["sender"]
        stream = counter(sender["socket"])
        check(stream not in flows, "duplicate TCP stream")
        retrans = sender.get("retransmits")
        flows[stream] = {
            "receiver_mbps": number(entry["receiver"]["bits_per_second"]) / 1e6,
            "sender_retransmits": counter(retrans) if retrans is not None else None,
            "sockets": [],
        }
    seen = set()
    for pair in snapshots:
        stream = counter(pair["stream"])
        check(stream in flows and pair["leg"], "unmatched TCP stream")
        a, b = pair["before"], pair["after"]
        key = (a["tuple"], a["cookie"])
        check(all(key) and key == (b["tuple"], b["cookie"]), "socket identity changed")
        check(a["cookie"] not in seen, "socket assigned twice")
        seen.add(a["cookie"])
        check(start <= number(a["ms"]) < number(b["ms"]) <= end, "outside TCP window")
        delta = {"leg": pair["leg"], "cookie": a["cookie"], "ms": [a["ms"], b["ms"]]}
        # A socket that existed on both sides can still have been idle.
        delta["mask_changes_ms"] = [c["ms"] for c in changes
                                    if a["ms"] <= c["ms"][0] and c["ms"][1] <= b["ms"]]
        for k in ("tcpi_total_retrans", "tcpi_dsack_dups", "tcpi_reord_seen",
                  "tcpi_rcv_ooopack", "dsack_acks"):
            delta[k] = None
            if k in a and k in b:
                delta[k] = counter(b[k]) - counter(a[k])
                check(delta[k] >= 0, "counter reset or wrap: " + k)
        flows[stream]["sockets"].append(delta)
    return flows


def evaluate(trial):
    iperf = trial["iperf"]
    check(not iperf.get("error"), "iperf failed")
    test = iperf["start"]["test_start"]
    check(not test.get("bidir"), "use one direction at a time")
    protocol = test["protocol"]
    check(protocol in ("TCP", "UDP"), "expected TCP or UDP")
    check(test["reverse"] in (0, 1), "missing direction")
    reverse = bool(test["reverse"])
    count = counter(test["num_streams"])
    check(count > 0, "no streams")
    rx = iperf["end"]["sum_received"]
    start = number(trial["start_ms"])
    end = start + number(rx["seconds"]) * 1000
    check(end > start, "empty transfer")
    check(trial["case"] and number(test["duration"]) > 0, "expected a named timed trial")
    mode = trial["mode"]
    check(mode in ("auto", "off", "on"), "unknown mode")
    issues = []
    report = {
        "mode": mode, "start_ms": start, "end_ms": end,
        "receiver_mbps": number(rx["bits_per_second"]) / 1e6,
        "steering": steering(trial, start, end, issues),
        "conditions": conditions(trial, start, end, issues),
        "load": load_intervals(trial, start, end, issues),
        "issues": issues,
    }
    if rx["seconds"] < test["duration"] - 0.001:
        issues.append("short receiver window")
    replies = sorted(number(ms) for ms in trial["ping_ms"] if ms is not None)
    if not replies:
        issues.append("no ping replies")
    report["ping"] = {
        "received": len(replies), "lost": len(trial["ping_ms"]) - len(replies),
        "median_ms": statistics.median(replies) if replies else None,
        "p99_ms": replies[math.ceil(0.99 * len(replies)) - 1] if replies else None,
    }
    if protocol == "TCP":
        report["flows"] = tcp_flows(iperf, trial.get("tcp_info", []), start, end,
                                    report["steering"]["changes"])
        check(len(report["flows"]) == count, "TCP stream count mismatch")
    else:
        ooo = order(iperf, reverse, count)
        if ooo is None:
            issues.append("no receiver order count")
        report["udp"] = {"out_of_order": ooo, "lost": counter(rx["lost_packets"]),
                         "receiver_counter": counter(rx["packets"])}
        udp_changes(iperf, reverse, start, end, report["steering"]["changes"])
    key = (trial["case"], tuple(sorted(trial["cores"])), trial["path"], protocol,
           reverse, count, number(test["duration"]), counter(test["blksize"]),
           number(test.get("target_bitrate", 0)), number(test.get("omit", 0)),
           tuple(sorted(trial["queues"].items())))
    return key, report


def compare(trials):
    groups = defaultdict(dict)
    for trial in trials:
        key, report = evaluate(trial)
        check(report["mode"] not in groups[key], "duplicate mode, use a distinct case per repeat")
        groups[key][report["mode"]] = report
    check(groups, "no trials")
    for key, reports in groups.items():
        name, cores, path, protocol, reverse, count, duration, size, rate, omit, queues = key
        result = {"case": name, "cores": cores, "path": path, "protocol": protocol,
                  "reverse": reverse, "streams": count, "duration": duration,
                  "blksize": size, "target_bitrate": rate, "omit": omit,
                  "queues": dict(queues), "trials": reports,
                  "auto_vs_faster_fixed_pct": None}
        reasons = []
        if len(reports) != 3:
            reasons.append("missing mode")
        if any(r["issues"] for r in reports.values()):
            reasons.append("see trial issues")
        elif len(reports) == 3:
            for field in CONTROLS:
                reference = profile(reports["off"], field)
                if any(profile(reports[m], field) != reference for m in ("on", "auto")):
                    reasons.append("different " + field + " history")
        result["comparison_issues"] = reasons
        if not reasons:
            best = max(reports[m]["receiver_mbps"] for m in ("on", "off"))
            if best:
                result["auto_vs_faster_fixed_pct"] = round(
                    100 * (reports["auto"]["receiver_mbps"] / best - 1), 3)
            else:
                reasons.append("zero fixed receiver rates")
        yield result


if __name__ == "__main__":
    try:
        results = list(compare(json.loads(line) for line in sys.stdin if line.strip()))
        print(json.dumps(results, indent=2, allow_nan=False))
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        sys.exit(f"Invalid RPS trial: {error}")
