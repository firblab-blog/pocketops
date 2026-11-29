#!/usr/bin/env bash
# =============================================================================
# device-test.sh: run the on-device checks from this machine, in one command.
# =============================================================================
# Copies scripts/devtest/agent.py to the CardputerZero, runs it over SSH,
# and brings back a report: pass/fail per scenario and a screenshot of every
# step, in target/device-test/<time>/index.html. The agent drives pocketops
# by injecting keys and reading the screen; see its header for how, and for
# what it touches (it moves ~/.config/pocketops aside and back).
#
# Before running: install the build to test, quit pocketops, and leave
# pocketops selected in the launcher (the agent starts it with Enter).
#
# Usage:   bash scripts/device-test.sh [SCENARIO ...]   (default: all)
#          scenarios: env sandbox first-launch fresh-no-sources
#          leave-without-saving broken forgot missing-token store-removed
#          lock-clash home
# Env:     POCKETOPS_DEVICE   ssh target, user@host (required)
#          POCKETOPS_SSH_KEY  identity file (optional; unset or empty uses
#                             your ssh agent and ssh config)
# Needs:   ssh, scp, python3 here; python3 on the device (Pi OS has it); the
#          device user in the input and video groups.
# =============================================================================
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ -z ${POCKETOPS_DEVICE:-} ]]; then
  echo "POCKETOPS_DEVICE is not set (user@host of the device)" >&2
  exit 2
fi
device=$POCKETOPS_DEVICE
key=${POCKETOPS_SSH_KEY:-}
ssh_opts=(-o BatchMode=yes)
[[ -n $key ]] && ssh_opts+=(-i "$key")

remote=$(ssh "${ssh_opts[@]}" "$device" 'mktemp -d /tmp/pocketops-devtest.XXXXXX')
# Run by the trap (shellcheck 0.11 calls that SC2329); $remote expands here.
# shellcheck disable=SC2029,SC2329
cleanup() { ssh "${ssh_opts[@]}" "$device" "rm -rf '$remote'" || true; }
trap cleanup EXIT

scp -q "${ssh_opts[@]}" scripts/devtest/agent.py "$device:$remote/agent.py"

# Scenario names are checked by the agent; quote each for the remote shell.
args=""
for a in "$@"; do
  [[ $a =~ ^[a-z-]+$ ]] || { echo "device-test: bad scenario name: $a" >&2; exit 2; }
  args+=" $a"
done

status=0
# shellcheck disable=SC2029  # $remote and $args are expanded here on purpose
ssh "${ssh_opts[@]}" "$device" "python3 -I '$remote/agent.py' --out '$remote/out'$args" \
  || status=$?

out="target/device-test/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
scp -q -r "${ssh_opts[@]}" "$device:$remote/out/." "$out/" || true
if [[ -f $out/report.json ]]; then
  python3 -I scripts/devtest/report.py "$out"
  echo "report: $out/index.html"
fi
exit "$status"
