# Passive RPS regression and offline comparison

[The policy](../../docs/performance.md#automatic-receive-steering) uses CPU time
and receive counters. The test in [passive.rs](../../crates/wanderland/src/tuning/passive.rs)
named `replay_on_two_and_four_cores_through_the_actual_mask_write` feeds both
fixed modes and auto into the same sampler. It uses synthetic ticks, a
temporary queue and a simulated clock. With an up-to-date wanderland test
binary, select `tuning::passive::tests::` to include the tests for CPU sets,
pressure, resets, hold time and arbitration between transport and tunnel.

## Cases to distinguish

* A cold, idle sampler takes its CPU baseline at the first qualifying RX
  sample. With two-second samples, the next three qualifying intervals arm
  auto on four cores, the next five on two cores. A shorter burst from idle
  must leave it off. Idle between tests matters because networks share one
  CPU baseline.
* Keep the first continuous transfer separate from the next burst. Pressure
  alone never commits a change during heavy RX. A quiet interval after
  sustained pressure can enable steering for the next burst. A minute of
  quiet can turn it off. Fixed on and off stay fixed. For CPUs 0 and 1
  the full mask is `3`, for CPUs 0 through 3 it is `f`.
* A quiet two-second sample allows up to 32 packets **and** 32 KiB. Even
  one new RX packet between sample and final counter check vetoes the
  write. A sparse continuous flow can still pass both checks. A packet
  already queued on the previous core may be overtaken by a later one
  on the new core. The last check cannot detect backlogs or a packet
  arriving between check and write. An administrative setting change
  bypasses the passive wait. Keep it outside a timed comparison.
* Compare the same direction, peer, shaping limit, relay state, offered
  load, flow count, packet size, queue topology and CPU set. Use a separate
  case for a spike, sustained pressure, a low-rate tail, the next burst,
  and each repetition. On an encrypted path, look for reordering already
  at WireGuard input. Bundle sequence numbers, inner UDP sequence numbers
  and TCP duplicate acknowledgements describe different events.

## Keep the guest comparison independent of the bench split

The [bench script](../../scripts/bench.sh) can overwrite the masks under test.
`rps_set` selects both site underlay interfaces and both router ports by IPv4
address and writes every RX queue on them. The default split pins each to a
single CPU when a spare or explicitly selected core is available. Even with
`--no-split`, an encrypted side and available `PROBE_CORE` make WireGuard TX
discovery set masks in every topology. The subsequent reset writes zero on
the interfaces it set, without restoring their previous masks. `SPEEDTEST=0`
only skips the active speed test.

For the planned isolated guest run, leave that script and its probes out.
Use the existing protected setup and teardown. Let the daemon alone change
the masks. Start with one direction, one independent path and the other two
off. For each CPU set replay the same controlled lead-in, pressure, quiet
gap and next burst for off, on and auto. Read back the queues throughout.
Record TCP goodput and concurrent ping. For packet order use a matching
numbered UDP run including the low-rate tail around a possible switch.

## Offline use

Only the Python standard library is needed. The scripts read recordings or
synthetic inputs. They start no services and collect no data.

```sh
python3 -B tests/bench/test_rps_compare.py -v
python3 -B tests/bench/test_rps_compare.py --examples | python3 -B tests/bench/rps_compare.py
python3 -B tests/bench/rps_compare.py < recorded-trials.jsonl
```

The example generator emits six invented TCP trials. The second command
checks the input format and presents two groups of three modes. For real
recordings supply one JSON object per line. Use a single aligned clock in
milliseconds per trial. Preserve the raw files for the comparison.

| Input | Meaning |
| --- | --- |
| `case` | Scenario and repetition ID. Keep peer, topology and relay state fixed. Equal names alone cannot establish equal conditions. |
| `path`, `mode` | One of `transport`, `trunk`, `tunnel` and one of `off`, `on`, `auto`. Keep the other two paths off. |
| `cores` | List of the two or four usable CPU numbers in the order of the load counters. |
| `queues` | Map each path to its separate single RX queue, such as `eth0/rx-0`. Use the real lower interface. A shared card cannot isolate these choices. |
| `start_ms`, `iperf` | Start of the measured interval after any omitted warm-up and the iperf3 JSON from the client. Include the server output for a UDP upload. Use a timed, unidirectional transfer. |
| `ping_ms` | Concurrent probe results in this window. One number per reply and one `null` per missing reply. |
| `masks` | Chronological pairs `[ms, {"eth0/rx-0":"f", "eth1/rx-0":"0", "vx0/rx-0":"0"}]`. Read actual `rps_cpus` values including any additional observed queues. Bracket the window. |
| `conditions` | Chronological intervals of verified sender and external conditions, including the lead-in. See below. |
| `load` | Chronological rows `[ms, [cpu0, cpu1, ...], rx_packets, rx_bytes]`. Each CPU is the first eight cumulative fields of its /proc/stat line. Use RX counters of the selected card. |
| `tcp_info` | Optional matched per-socket observations described below. An empty list leaves per-socket attribution open. |

### Matching the inputs

An example `conditions` array for a transfer beginning at 1000 ms follows.

```json
[
  {"ms":[500,1000], "phase":"gap", "limit_bps":100000000, "offered_bps":0, "external":{}},
  {"ms":[1000,3000], "phase":"burst", "limit_bps":100000000, "offered_bps":"saturated", "external":{}}
]
```

* Each `ms` pair covers one verified interval from the first timestamp up
  to the second. Start before the transfer at the same known initial state,
  including earlier pressure and pauses that could affect auto. Cover the
  full receiver window. Split at every change. Use `idle`, `spike`, `burst`,
  `steady`, `gap` or `tail` for `phase`. Leave gaps in the evidence visible.
  Two matching endpoint samples alone cannot prove the intervening profile.
* `limit_bps` is the effective sender limit in positive integer bit/s for
  this direction, or `"unlimited"` when verified disabled. Record changes at
  the sending peer, including during downloads. A configured maximum or a
  single status value outside the interval is insufficient.
* `offered_bps` is the independently verified offered rate in integer bit/s,
  zero for a pause. Reserve `"saturated"` for a verified continuously backlogged
  source. Neither an iperf target of zero nor receiver throughput proves this.
  `external` maps independent background inputs to nonnegative numbers in
  consistent units, e.g. `{"cpu_workers":1,"other_bps":5000000}`. Use `{}`
  only for confirmed absence of extra load. Unknown inputs can be `null`.

The tool compares the value and timing of every change relative to
`start_ms`, including the lead-in. Extra samples of an unchanged value have
no effect. Reported conditions stop at the actual receiver end. Missing,
overlapping, unequal or incomplete histories leave the percentage `null`.
Older records without this evidence still give per-run results. See
`comparison_issues` and each trial's `issues` for exclusions.

CPU and RX are measured responses that may change with steering. Their
magnitudes do not need to match. For comparison, bracket the transfer with
`load` samples and include at least one complete interval inside. Only whole
intervals inside the window are shown. Gaps over the passive sampler's
three-second upper bound exclude comparison.

### Reading the results

The result keeps each mode separately. It reports receiver Mbit/s, median
and nearest-rank p99 ping with replies and losses, each observed queue mask,
and mask changes as brackets `(left, right]`. `during` means the bracket is
inside the transfer, `boundary` that it may overlap it. `outside` is useful
when the same trace spans two bursts. Sample more frequently than the
two-second daemon interval to narrow brackets. Unchanged samples cannot
exclude a brief switch between them.

Only matched triples get a percentage difference of auto to the faster
fixed receiver rate. The tool withholds that figure for changes in or
across the window, missing coverage, mask sampling gaps over two seconds,
unexpected masks, short transfers, missing ping replies altogether or
unknown UDP order. It does not infer a CPU bottleneck or a performance
win from that figure. Review p99 together with reply count. In a short
series p99 is often just the maximum. Examine loss separately from
reordering. With reverse UDP use the local receiver stream counters. For
forward UDP the server receiver JSON or its final `[SUM]` line supplies
the order count. Missing evidence stays unknown.

UDP loss and order totals survive a mask change. With synchronized receiver
JSON and zero omitted warm-up, `udp_intervals` lists receiver `sum` intervals
wholly inside both the transfer and the observed change bracket. Align
`start_ms` with the receiver's time origin. Missing counters stay `null`,
including order if only a final count is available. Negative interval loss
corrections retain their sign. An empty list supplies no interval evidence.
Totals are never apportioned to a bracket. Even a covered interval cannot
establish that a switch caused the event.

## Attributing TCP retransmits and D-SACKs

The host counters `TcpRetransSegs` and `TcpExtTCPDSACKRecv` include other
sockets. Their deltas cannot identify a stream. The iperf sender counts
retransmissions per stream when available, while the receiver supplies
goodput. Keep these separate from every leg of a split connection.

Map the original flow by run, endpoint, namespace, direction and TCP
five-tuple to the socket ID in the client JSON. For reverse traffic match
the reversed endpoints on the sender. A relay needs an explicit record
linking the original flow to each application-facing socket and MPTCP leg,
then the leg to its subflow tuples and socket lifetimes. See
[relay socket handling](../../crates/wanderland/src/relay/sock.rs) for the
available token and subflow identities. A pooled or reused leg with no
unique mapping stays unattributed. Exclude control sockets and background
flows. Do not assign a tunnel-wide pacer counter to one socket.

Each entry in `tcp_info` gives the matched stream ID and one leg. Here
`tuple` stands for the same endpoint, namespace and five-tuple on both
observations. Both it and the socket cookie can be stable local aliases.
Qualify cookies by host so that a socket appears only once per trial.

```json
{
  "stream": 5, "leg": "sender",
  "before": {"ms": 1010, "tuple": "siteA/ns1/tcp7", "cookie": "c1",
             "tcpi_total_retrans": 11, "tcpi_dsack_dups": 7},
  "after":  {"ms": 2990, "tuple": "siteA/ns1/tcp7", "cookie": "c1",
             "tcpi_total_retrans": 14, "tcpi_dsack_dups": 9}
}
```

The tool checks identity, time bounds, duplicate assignment and counter
resets. It reports each delta only over the recorded socket window and
lists mask changes wholly within it. A socket can be idle throughout such
a change. Use per-flow sequence and ACK timestamps around that bracket to
verify overtaking. Compare both ends to distinguish duplicate delivery,
retransmission and reordering.

Where available, record `tcpi_total_retrans`, `tcpi_dsack_dups` and
`tcpi_reord_seen` at the sender, `tcpi_rcv_ooopack` at the receiver.
D-SACK duplicate segment counts do not measure the number of D-SACK ACKs.
For that question supply a separate cumulative `dsack_acks` count of
D-SACK-bearing ACKs attributed to this socket at the sender. Leave it
absent when the recording cannot establish it. Never sum the same
retransmission across layers.
