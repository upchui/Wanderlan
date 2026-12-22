# Fixed four lanes against 1.5.0

This is an offline comparison of saved data. No runner is provided here.
Reserve an exclusive slot with the coordinator first. Only the guarded
runner from ea01fb49 in an isolated guest without host networks is in scope.
Keep the hardware check separate. Do not start a sweep or an Auto run as
part of this comparison.

## First comparison

Print the order with `python3 -B compare.py <full-candidate-commit>`.
A is 94ff1821e68a983d37bf34445928b7af8c295456 (1.5.0). B is that candidate.
Use the same revision at both ends. In each of three rounds run A then B
with data from 1 to 2, B then A from 2 to 1. Reverse the order in round
two. Run all twelve windows serially. The direction of the TCP data and
the direction of a ping are independent.

* Keep one identical guest, vCPU placement, kernel, offloads, RPS, MTU,
  queue allowance, disabled send shaping, TCP congestion control, clients
  and path. Use the same FIFO at 100 Mbit/s, 10 ms each way, no added loss.
  Record image, commits, program hashes and settings. The guest contains
  both peers, clients and router. Its aggregate CPU includes their work.
* For **each** window restore the same clean state, including learned
  relay caps and limits. Establish the path before either daemon sees
  its first probe. Configure four fixed lanes per tunnel at **both** ends.
  Wait for agreement, all three extra handshakes and a ready relay.
  No tuning, probing by another test or competing transfer. Verify that
  all four subflows are present at both ends. The 1.5.0 control has no
  active count field. Verify it from the fixed count, handshakes and
  relay lane counters. Save status JSON before, during and after.
* Prime for 20 s in the tested direction, one relayed TCP stream, then
  measure 10 s of idle CPU. Start a fresh identical single-stream CUBIC
  transfer from client 1, using reverse data mode for 21. Check that the
  control and data connections split and the payload crosses the relay.
  Align all counters to the same 20 s monotonic receive interval. Count
  received payload only. Collect 400 timestamped ping requests per direction
  at 20 Hz inside the window. Match sequence numbers once, in send order.
  Keep timeouts as null and save raw events. Reject partial windows,
  losses, stale floors, resets, fallback, clock skew and guest steal.
* Read the guest's aggregate CPU counter before and after each interval.
  Use user + nice + system + irq + softirq in clock ticks, excluding
  iowait, idle and steal. Guest columns are already included in user/nice.
  Save the raw counters, get CLK_TCK in this guest, and include daemon and
  per-core deltas as diagnostics. CPU ms/GiB is the busy time minus the
  immediately preceding idle rate times the measured duration, divided by
  receiver GiB. Keep gross CPU too. Do not subtract unrelated host slices.

## Data and decision

Append the following fields to **each** ordered plan object, in one JSON
array. See `test_compare.py` for synthetic examples.

* `ok`, `fresh`, `relayed` are true only after verifying the exit status,
  timing and setup, fresh state and relayed payload respectively.
* `agreed`, `active`, `fixed` are each [4, 4]. `floor_us` and `aim_us` are
  pairs in site order from the relay under load. Keep the time series
  separately. A floor outside 18–25 ms indicates a path or setup problem.
* `splits_delta` is the initiating site's count increase. `failed_delta`
  and `plain_delta` count failures and memory fallbacks at either end.
* `seconds`, `rx_bytes`, `clk_tck`, `idle_seconds`, `idle_busy_ticks`,
  `busy_ticks`, `steal_ticks` are interval lengths, byte count, clock
  frequency and counter deltas. `ping_ms` has arrays named "12" and "21".

Evaluate with `python3 -B compare.py <full-candidate-commit> rows.json`.
Exit 2 means invalid. Exit 1 means stop on a median of paired differences
above +3% CPU/GiB, 3% throughput loss, +5 ms median ping or +10 ms p90
for either direction. Report each pair and its range. Review outliers,
order effects, RTT aims, retransmits and disagreement across rounds even
on exit 0. Three pairs are a short check. They cannot establish equivalence.
Further trials of 2/4/8/16 and Auto need a separate decision.
