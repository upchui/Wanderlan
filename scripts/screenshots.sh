#!/usr/bin/env bash
# Makes the images of the README in docs/screenshots (see its README.md).
# Usage: scripts/screenshots.sh tui|gif|cli|all
#   tui  the screenshots of the terminal UI: its own views over the test
#        data, drawn as SVG (the ignored tests in tui/ui/screenshots.rs)
#   gif  the animated demo from the same views (frames as SVG, then a GIF)
#   cli  outputs of the command line on a real two-site test network (the
#        integration topology: kernel modules and the testnode image as in
#        scripts/integration.sh), saved as text and drawn as SVG
#   all  everything
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=docs/screenshots
FRAMES=target/screenshots/frames
# Converts the frames: rsvg-convert, the DejaVu fonts and ffmpeg.
TOOLS_IMAGE=wanderlan-screenshots
COMPOSE=(docker compose -p wanderlan-it -f tests/integration/compose.yml)

# Runs one of the ignored tests of tui/ui/screenshots.rs.
screenshot_test() {
  scripts/cargo.sh test -p wanderlan --bin wanderlan -- \
    --ignored --exact "tui::ui::screenshots::$1"
}

tools() {
  docker build -q -t "$TOOLS_IMAGE" - >/dev/null <<'EOF'
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update \
 && apt-get install -y --no-install-recommends librsvg2-bin fonts-dejavu-core ffmpeg \
 && rm -rf /var/lib/apt/lists/*
EOF
  docker run --rm --user "$(id -u):$(id -g)" -e XDG_CACHE_HOME=/tmp \
    -v "$PWD":/src -w /src "$TOOLS_IMAGE" "$@"
}

tui() {
  screenshot_test tui
}

gif() {
  rm -rf "$FRAMES"
  screenshot_test demo
  # Each frame as PNG about 1000 px wide, then one palette for all of them
  # and the durations of frames.txt (the last frame named twice: the
  # concat demuxer takes the duration of the last entry from the next).
  tools sh -euc '
    cd "$1"
    : >list.txt
    last=
    while read -r frame secs; do
      rsvg-convert -w 1000 -b "#1b1e24" "$frame" -o "${frame%.svg}.png"
      printf "file %s\nduration %s\n" "${frame%.svg}.png" "$secs" >>list.txt
      last=${frame%.svg}.png
    done <frames.txt
    printf "file %s\n" "$last" >>list.txt
    ffmpeg -v error -y -f concat -safe 0 -i list.txt \
      -vf "split[a][b];[a]palettegen=max_colors=96:stats_mode=full[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" \
      -fps_mode vfr -loop 0 demo.gif
  ' sh "$FRAMES"
  cp "$FRAMES/demo.gif" "$OUT/demo.gif"
  ls -l "$OUT/demo.gif"
}

# x <service> <command>: runs a command in a container of the topology.
x() {
  "${COMPOSE[@]}" exec -T "$1" bash -c "$2"
}

# capture <name> <command>: saves what the command prints on site1 (hq),
# with the command as its first line.
capture() {
  {
    printf '$ %s\n' "$2"
    x site1 "$2" 2>&1 || true
  } >"$OUT/cli-$1.txt"
}

cli() {
  scripts/load-modules.sh
  export TESTNODE_IMAGE="${TESTNODE_IMAGE:-wanderlan-testnode}"
  docker build -f docker/Dockerfile --target testnode -t "$TESTNODE_IMAGE" \
    --build-arg WANDERLAN_VERSION="$(scripts/version.sh)" \
    --build-arg WANDERLAN_COMMIT="$(scripts/version.sh --commit)" .
  # The topology with two sites (case 10 leaves both up, with a client in
  # VLAN 20 at each).
  trap '"${COMPOSE[@]}" down -v --remove-orphans -t 2 >/dev/null 2>&1' EXIT
  KEEP=1 CASES=10 tests/integration/run.sh
  # The names of the README: every site renames itself.
  x site1 "wanderlan rename site1 hq --confirm"
  # site2 refuses a change of its own until the sync brought it that one.
  for _ in $(seq 30); do
    x site2 "wanderlan rename site2 office --confirm" >/dev/null 2>&1 && break
    sleep 1
  done
  x site2 "wanderlan status --json | jq -e '.site == \"office\"'" >/dev/null
  for _ in $(seq 60); do
    if x site1 "wanderlan status --json | jq -e '.peers[] | select(.name == \"office\" and .reachable)'" >/dev/null 2>&1 &&
      x site2 "wanderlan status --json | jq -e '.peers[] | select(.name == \"hq\" and .reachable)'" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  # A few probes more for the round trips.
  sleep 10

  capture invite "wanderlan invite --name lab"
  code=$(grep -oE '[0-9A-Z]{5}-[0-9A-Z]{5}' "$OUT/cli-invite.txt" | head -n 1)
  if [ -n "$code" ]; then
    x site1 "wanderlan invite delete $code" >/dev/null
  fi
  # status and perf during a transfer between the clients (VLAN 20).
  x c-site2 "iperf3 -s -D -1"
  sleep 1
  x c-site1 "iperf3 -c 10.20.0.2 -t 16 -b 900M" </dev/null >/dev/null &
  local iperf=$!
  sleep 5
  capture status "wanderlan status"
  capture perf "wanderlan perf"
  wait "$iperf" || true
  capture kernel "wanderlan kernel"

  "${COMPOSE[@]}" down -v --remove-orphans -t 2 >/dev/null 2>&1
  trap - EXIT
  screenshot_test cli
}

case "${1:-}" in
  tui) tui ;;
  gif) gif ;;
  cli) cli ;;
  all)
    tui
    gif
    cli
    ;;
  *)
    echo "usage: $0 tui|gif|cli|all" >&2
    exit 2
    ;;
esac
