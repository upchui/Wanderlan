#!/usr/bin/env bash
# shellcheck shell=bash
# Which case runs where. Cases that build on each other are a chain: they
# run one after the other in one topology. Every chain starts in fresh
# containers, so chains can run on different machines: parts.sh shares them
# out over the parts of CI (`PART=1/3 run.sh`), and run.sh runs those of its
# part, or all of them one after the other.
#
# A case says in the comment at its top where it belongs:
#   # Starts from: nothing                 a new chain, in fresh containers
#   # Starts from: five sites              a new chain; run.sh sets up the
#                                          network of five_sites (lib.sh) first
#   # Goes on after: <case>                in the chain of that case, by its
#                                          file name without .sh
#   # Runs at the end of: every chain      (case 99)
#   # Runs only: when CASES names it       (case 91)
# One that says nothing goes on after the case before it. So a new case is
# in a chain, and in a part, without a word about it anywhere.
#
#   parts.sh show [<parts>]   the chains, and what each part runs; an error
#                             where a case is in no part or in two
#   parts.sh verify           reads what the parts ran (a line "<part> " and
#                             a line of .run/ran each) and compares it with
#                             the case files: an error where a case ran in no
#                             part or in two, checked nothing or failed
# Sourced (by run.sh) it only defines the functions.

PARTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The cases whose chains the parts share out, and the time each takes.
CASES_DIR="${CASES_DIR:-$PARTS_DIR/cases}"
CASE_SECONDS="${CASE_SECONDS:-$PARTS_DIR/seconds}"
# Of a case without a line in that file; of the start and end of a chain.
NEW_CASE_SECONDS=120
declare -A START_SECONDS=([nothing]=15 ["five sites"]=45)

parts_error() {
  echo "error: $*" >&2
  # GitHub Actions annotations are visible without access to the job logs.
  [ "${GITHUB_ACTIONS:-}" != true ] || echo "::error title=Integration tests::$*"
}

# case_files: the names of the files of the cases, in the order they run in
# (the same on every machine).
case_files() { (cd "$CASES_DIR" && LC_ALL=C && export LC_ALL && printf '%s\n' *.sh | sort); }

# read_cases: reads the cases into
#   ALL_CASES     their names (the file without .sh), in order, but CLOSING
#   CLOSING       the case at the end of every chain (or empty)
#   CHAINS        the first case of each chain, which names it
#   CHAIN_OF      case -> its chain
#   START_OF      chain -> what it starts from
#   ON_REQUEST    case -> 1 for one that runs only when CASES names it
#   SECONDS_OF    case -> how long it takes
read_cases() {
  local file name line key value start after previous="" bad=0
  ALL_CASES=() CHAINS=() CLOSING=""
  declare -gA CHAIN_OF=() START_OF=() ON_REQUEST=() SECONDS_OF=()
  for file in "$CASES_DIR"/*; do
    [[ "${file##*/}" =~ ^[0-9]{2}-[a-z0-9-]+\.sh$ ]] && [ -f "$file" ] && continue
    parts_error "${file##*/}: a case is a file <two digits>-<name>.sh (small letters, digits, -)"
    bad=1
  done
  [ "$bad" = 0 ] || return 1
  while read -r name value; do
    [[ "$name" == [0-9]* && "$value" =~ ^[0-9]{1,5}$ ]] && SECONDS_OF[$name]=$((10#$value))
  done <"$CASE_SECONDS"
  while read -r file; do
    name="${file%.sh}" start="" after=""
    while IFS= read -r line; do
      [[ "$line" == "#"* ]] || break
      # (A line that only looks like one of them would be a comment, and
      # the case in a chain it is not made for.)
      [[ "$line" =~ ^#\ *(Start|Go|Run)(s|es)?\ [A-Za-z\ ]*: ]] || continue
      key="${line%%:*}" value="${line#*: }"
      case "$key: $value" in
        "# Starts from: nothing" | "# Starts from: five sites") start="$value" ;;
        "# Goes on after: "*) after="$value" ;;
        "# Runs at the end of: every chain")
          [ -z "$CLOSING" ] || { parts_error "$name and $CLOSING both end every chain"; bad=1; }
          CLOSING="$name"
          ;;
        "# Runs only: when CASES names it") ON_REQUEST[$name]=1 ;;
        *)
          parts_error "$name: not understood: $line (tests/integration/parts.sh names what it may say)"
          bad=1
          ;;
      esac
    done <"$CASES_DIR/$file"
    if [ "$CLOSING" = "$name" ]; then
      [ -z "$start$after${ON_REQUEST[$name]:-}" ] || { parts_error "$name ends every chain: it is in none of its own"; bad=1; }
      continue
    fi
    if [ -n "$start" ] && [ -n "$after" ]; then
      parts_error "$name starts a chain and goes on after $after: only one of them"
      bad=1
    elif [ -n "$after" ] && [ -z "${CHAIN_OF[$after]:-}" ]; then
      parts_error "$name goes on after $after: there is no such case before it"
      bad=1
    fi
    if [ -z "$start$after" ]; then
      after="$previous"
      [ -n "$after" ] || start="nothing"
    fi
    if [ -n "$start" ]; then
      CHAINS+=("$name")
      START_OF[$name]="$start"
      CHAIN_OF[$name]="$name"
    else
      CHAIN_OF[$name]="${CHAIN_OF[$after]:-$name}"
    fi
    ALL_CASES+=("$name")
    previous="$name"
  done < <(case_files)
  [ "$bad" = 0 ]
}

# cases_of <chain>: its cases, in order, but the closing one.
cases_of() {
  local name
  for name in "${ALL_CASES[@]}"; do
    [ "${CHAIN_OF[$name]}" != "$1" ] || printf '%s\n' "$name"
  done
}

# chain_seconds <chain>: how long it takes without the cases that run only
# on request; 0 where nothing else is in it.
chain_seconds() {
  local name sum=0
  for name in $(cases_of "$1"); do
    [ -n "${ON_REQUEST[$name]:-}" ] || sum=$((sum + ${SECONDS_OF[$name]:-$NEW_CASE_SECONDS}))
  done
  [ "$sum" = 0 ] || sum=$((sum + ${START_SECONDS[${START_OF[$1]}]} + ${SECONDS_OF[$CLOSING]:-0}))
  echo "$sum"
}

# share_out <parts>: PART_OF (chain -> its part, from 1) and PART_SECONDS.
# The longest chain first, each to the part with the least to do.
share_out() {
  local parts="$1" chain seconds part least
  declare -gA PART_OF=() PART_SECONDS=()
  for ((part = 1; part <= parts; part++)); do PART_SECONDS[$part]=0; done
  while read -r seconds chain; do
    [ "$seconds" != 0 ] || continue
    least=1
    for ((part = 2; part <= parts; part++)); do
      ((PART_SECONDS[$part] >= PART_SECONDS[$least])) || least=$part
    done
    PART_OF[$chain]=$least
    PART_SECONDS[$least]=$((PART_SECONDS[$least] + seconds))
  done < <(for chain in "${CHAINS[@]}"; do echo "$(chain_seconds "$chain") $chain"; done | LC_ALL=C sort -k1,1nr -k2)
}

# show_parts <parts>: what each part runs, with the time it should take.
# Compares it with the files: every case is in exactly one part.
show_parts() {
  local parts="$1" part chain name file bad=0 list
  local -A seen=()
  share_out "$parts"
  for ((part = 1; part <= parts; part++)); do
    echo "part $part of $parts: about $(((PART_SECONDS[$part] + 30) / 60)) min"
    [ "${PART_SECONDS[$part]}" != 0 ] || { parts_error "part $part of $parts has nothing to do"; bad=1; }
    for chain in "${CHAINS[@]}"; do
      [ "${PART_OF[$chain]:-}" = "$part" ] || continue
      list=()
      for name in $(cases_of "$chain"); do
        [ -z "${ON_REQUEST[$name]:-}" ] || continue
        list+=("$name")
        seen[$name]=$((${seen[$name]:-0} + 1))
      done
      echo "  from ${START_OF[$chain]} ($(($(chain_seconds "$chain") / 60)) min): ${list[*]} ${CLOSING:+[$CLOSING]}"
    done
  done
  for name in "${ALL_CASES[@]}"; do
    if [ -n "${ON_REQUEST[$name]:-}" ]; then
      echo "in no part, only when CASES names it: $name"
      continue
    fi
    [ -n "${SECONDS_OF[$name]:-}" ] || echo "note: tests/integration/seconds has no time for $name, counted as $NEW_CASE_SECONDS s"
  done
  while read -r file; do
    name="${file%.sh}"
    [ "$name" = "$CLOSING" ] || [ -n "${ON_REQUEST[$name]:-}" ] || [ "${seen[$name]:-0}" = 1 ] || {
      parts_error "$name is in ${seen[$name]:-0} parts, not in 1"
      bad=1
    }
  done < <(case_files)
  [ "$bad" = 0 ]
}

# verify_ran: reads "<part> <chain> <case> <passed> <failed> <seconds>" lines
# (the case "(start)" is the start of a chain) and compares them with the
# files of the cases, not with the way they were shared out.
verify_ran() {
  local files closing on_request
  files=$(case_files | sed 's/\.sh$//')
  closing="$CLOSING" on_request="${!ON_REQUEST[*]}"
  awk -v files="$files" -v closing="$closing" -v on_request="$on_request" '
    function bad(text) { errors[++n_errors] = text }
    BEGIN { n = split(files, order, "\n"); for (i = 1; i <= n; i++) is_case[order[i]] = 1
            m = split(on_request, names, " "); for (i = 1; i <= m; i++) asked[names[i]] = 1 }
    NF != 6 || $1 !~ /^[1-9][0-9]*$/ || ($4 $5 $6) !~ /^[0-9]+$/ { bad("not understood: " $0); next }
    {
      part = $1; chain = $2; name = $3
      if (!(chain in started)) { chains[++n_chains] = chain; started[chain] = 0; closed[chain] = 0 }
      if (name == "(start)") started[chain]++
      else if (name == closing) closed[chain]++
      else if (!(name in is_case)) bad(name " ran in part " part ", but there is no such case")
      else { runs[name]++; where[name] = where[name] " " part }
      passed[name] += $4; failed[name] += $5; seconds[name] += $6
      if ($4 == 0) bad(name " in part " part " checked nothing")
      if ($5 != 0) bad(name " in part " part ": " $5 " check(s) failed")
      if (name == closing) where[name] = where[name] " " part
      parts[part] += $6; if (part > last) last = part
      all_passed += $4; all_failed += $5
    }
    END {
      printf "%-22s %6s %6s %7s  %s\n", "case", "checks", "failed", "seconds", "part"
      order[0] = "(start)"
      for (i = 0; i <= n; i++) {
        name = order[i]
        if (name in seconds) printf "%-22s %6d %6d %7d %s\n", name, passed[name] + failed[name], failed[name], seconds[name], where[name]
        if (i == 0 || name == closing) continue
        if ((name in asked) && runs[name] == 0) { printf "%-22s only when CASES names it\n", name; continue }
        if (runs[name] == 0) bad(name " ran in no part")
        else if (runs[name] > 1) bad(name " ran " runs[name] " times (parts" where[name] ")")
      }
      for (i = 1; i <= n_chains; i++) {
        chain = chains[i]
        if (started[chain] != 1) bad("the chain of " chain " started " started[chain] " times")
        if (closing != "" && closed[chain] != 1) bad(closing " ran " closed[chain] " times at the end of the chain of " chain)
      }
      printf "%-22s %6d %6d\n", "all", all_passed + all_failed, all_failed
      for (i = 1; i <= last; i++) printf "part %d: %d min of cases\n", i, (parts[i] + 30) / 60
      if (n_chains == 0) bad("no case ran")
      for (i = 1; i <= n_errors; i++) print "error: " errors[i]
      exit n_errors > 0
    }'
}

parts_main() {
  set -uo pipefail
  local out rc
  read_cases || return 1
  case "${1:-}" in
    show)
      [[ "${2:-3}" =~ ^[1-9][0-9]?$ ]] || { parts_error "not a number of parts: $2"; return 2; }
      show_parts "${2:-3}"
      ;;
    verify)
      out=$(verify_ran)
      rc=$?
      printf '%s\n' "$out"
      if [ "${GITHUB_ACTIONS:-}" = true ]; then
        sed -n 's/^error: /::error title=Integration tests::/p' <<<"$out"
      fi
      return "$rc"
      ;;
    *)
      echo "usage: parts.sh show [<parts>] | verify" >&2
      return 2
      ;;
  esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  parts_main "$@"
  exit
fi
