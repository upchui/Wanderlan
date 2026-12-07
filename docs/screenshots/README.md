# Screenshots

The images of the README. None is drawn by hand; `scripts/screenshots.sh`
makes them all again.

## The terminal UI

The views of `wanderlan` draw themselves into a test terminal over the test
data of the TUI (`crates/wanderlan/src/tui/fixtures.rs`: the site `hq` in a
network of six sites), with traffic and round trips made up to look like a
working day. `crates/wanderlan/src/tui/ui/screenshots.rs` writes each screen
as SVG: a terminal window in the colours of a dark theme, the box lines,
blocks and the dots of the graphs as shapes, so they look the same in every
browser.

| Image | What it shows |
|---|---|
| `overview.svg` | Overview (`1`) at 120×40: this site, the graph of all tunnels, the direct peers with their load, the sites of the network |
| `peer.svg` | The details of the peer `office` (Enter) at 100×40: the steering and the measuring of the pacer of its tunnel, traffic and round trips over 10 minutes, the traffic per VLAN |
| `sites.svg` | Sites (`2`) as a tree: `shop` is a client of `hq` |
| `vlans.svg` | VLANs (`3`) at 120×24: the VLANs of the network and the mappings of a client |
| `log.svg` | Log (`7`): the events of the network, in local time |
| `breakout.svg` | Breakout (`4`): the uplinks of the box and the local breakout per VLAN |
| `nat.svg` | NAT (`5`): the uplinks of the box and the port forwards of the clients |
| `macs.svg` | MAC table (`6`): the devices grouped by VLAN with IP address, DHCP name and vendor, the details of the selected one |
| `settings.svg` | Settings (`8`) of this site |
| `help.svg` | Help (`?`) of the overview |
| `demo.gif` | A tour of about 30 s at 120×40: the overview with its graph moving on, the details of `office`, then `lab` (blocked by the loop guard) and `home`, the sites as a tree and searched for "ho", VLANs, Breakout, Settings, Help, and back to the overview |

    scripts/screenshots.sh tui   # the SVGs above
    scripts/screenshots.sh gif   # demo.gif

`gif` writes the frames as SVG into `target/screenshots/frames`, then
converts them in a `debian:trixie-slim` container (`rsvg-convert`, the
DejaVu fonts, `ffmpeg` with one palette for all frames).

## The command line

Real outputs of `wanderlan` on a test network of two sites: the topology of
the integration tests (`tests/integration`, case 10), its sites renamed to
`hq` and `office`. `cli-*.txt` is what the commands printed, `cli-*.svg` the
same in a terminal window (a few words coloured: `ok`, `hint`, warnings and
errors).

| Image | Command |
|---|---|
| `cli-status.svg` | `wanderlan status` during a transfer between the clients of the two sites |
| `cli-invite.svg` | `wanderlan invite --name lab` (deleted again right after) |
| `cli-perf.svg` | `wanderlan perf` during the same transfer (`iperf3` in VLAN 20) |
| `cli-kernel.svg` | `wanderlan kernel` |

The sites of that topology are containers with a read-only `/proc/sys`, so
the status of `hq` says that the box cannot set its TCP congestion control
(`TCP congestion control of this box: cubic (cannot set bbr: /proc/sys is
read-only here)`); on a box of its own the line reads `bbr (set by
wanderlan; was cubic, back when it stops)`.

    scripts/screenshots.sh cli

It loads the kernel modules and builds the testnode image as
`scripts/integration.sh` does, runs case 10 with `KEEP=1`, captures the
outputs on `site1`, takes the topology down and draws the SVGs. Run it where
the integration tests may run (it uses the host kernel), not beside them.

## Everything

    scripts/screenshots.sh all
