#!/usr/bin/env bash
# =============================================================================
# test-launch.sh: check packaging/launch without a device.
# =============================================================================
# A stub `systemd-run` on PATH records each call's arguments and returns the
# next scripted exit code, so every path of the launch script runs here:
#   - the normal unit's arguments are exactly the read-only sandbox's;
#   - exit 10 starts the setup unit, which alone can write the config dir;
#   - exit 13 (Tab on the unlock screen) starts it on "Forgot your
#     passphrase?" (--forgot);
#   - after setup, 0 or 11 runs the app again; 12 or an error goes back to
#     the launcher;
#   - setup runs at most 3 times per launch: an app that keeps asking for
#     setup after that goes back to the launcher with an error.
#
# Usage: bash packaging/test-launch.sh   (run by scripts/ci-local.sh and CI)
# Needs: bash, coreutils. No systemd.
# =============================================================================
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

# The stub: append one record per call (arguments one per line, then a
# separator), and exit with the next line of $work/codes.
cat > "$work/bin/systemd-run" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$STUB_LOG"
echo '--' >> "$STUB_LOG"
code=$(head -n 1 "$STUB_CODES")
tail -n +2 "$STUB_CODES" > "$STUB_CODES.next"
mv "$STUB_CODES.next" "$STUB_CODES"
exit "${code:-0}"
STUB
chmod +x "$work/bin/systemd-run"

failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }

# The read-only sandbox, exactly as before setup existed. Changing the normal
# unit means changing this list on purpose.
sandbox=(
  --user --wait --pipe --collect --quiet
  -p NoNewPrivileges=yes
  -p ProtectSystem=strict
  -p ProtectHome=read-only
  -p PrivateTmp=yes
  -p "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK"
  -p RestrictNamespaces=yes
  -p RestrictRealtime=yes
  -p LockPersonality=yes
  -p MemoryDenyWriteExecute=yes
  -p SystemCallFilter=@system-service
  -p SystemCallArchitectures=native
  -p UMask=0077
)
normal() {
  printf '%s\n' "${sandbox[@]:0:5}" --unit=pocketops "${sandbox[@]:5}" /usr/bin/pocketops "$@"
  echo '--'
}
setup() {
  printf '%s\n' "${sandbox[@]:0:5}" --unit=pocketops-setup "${sandbox[@]:5}" \
    -p "ReadWritePaths=$HOME/.config/pocketops" /usr/bin/pocketops --setup "$@"
  echo '--'
}

forgot() {
  printf '%s\n' "${sandbox[@]:0:5}" --unit=pocketops-setup "${sandbox[@]:5}" \
    -p "ReadWritePaths=$HOME/.config/pocketops" /usr/bin/pocketops --setup --forgot "$@"
  echo '--'
}

# run NAME "CODES..." EXPECTED_EXIT EXPECTED_CALLS [launch args...]
# EXPECTED_CALLS is a string of n (normal), s (setup) and f (setup opened
# on "Forgot your passphrase?"), in order.
run() {
  local name=$1 codes=$2 want_exit=$3 calls=$4
  shift 4
  export HOME="$work/home-$name"
  mkdir -p "$HOME"
  export STUB_LOG="$work/$name.log" STUB_CODES="$work/$name.codes"
  : > "$STUB_LOG"
  local list
  read -r -a list <<< "$codes"
  printf '%s\n' "${list[@]}" > "$STUB_CODES"
  local got=0
  PATH="$work/bin:$PATH" sh "$here/launch" "$@" 2> "$work/$name.err" || got=$?
  [ "$got" = "$want_exit" ] || fail "$name: exit $got, want $want_exit"
  local want="" c
  for c in $(echo "$calls" | fold -w1); do
    case $c in
      n) want+=$(normal "$@"; echo x); want=${want%x} ;;
      s) want+=$(setup "$@"; echo x); want=${want%x} ;;
      f) want+=$(forgot "$@"; echo x); want=${want%x} ;;
    esac
  done
  [ "$(cat "$STUB_LOG")" = "${want%$'\n'}" ] || {
    fail "$name: systemd-run calls differ (want $calls)"
    diff <(printf '%s' "$want") "$STUB_LOG" >&2 || true
  }
}

run quit          "0"           0  n
run error         "1"           1  n
run args-passed   "0"           0  n --config /tmp/c.yaml
run open-setup    "10 0 0"      0  nsn
run setup-left    "10 11 0"     0  nsn
run nothing-runs  "10 12"       0  ns
run setup-error   "10 1"        1  ns
run setup-args    "10 0 0"      0  nsn --config /tmp/c.yaml
run twice         "10 0 10 0 0" 0  nsnsn
run loop-guard    "10 0 10 0 10 0 10" 1 nsnsnsn
run forgot        "13 0 0"      0  nfn
run forgot-left   "13 11 0"     0  nfn
run forgot-args   "13 0 0"      0  nfn --config /tmp/c.yaml
run forgot-nothing "13 12"      0  nf
run forgot-guard  "13 0 10 0 13 0 10" 1 nfnsnfn

# The setup unit can write only a directory that exists: launch makes it,
# private, before starting setup, and not otherwise.
[ -d "$work/home-open-setup/.config/pocketops" ] || fail "config dir not made before setup"
[ -n "$(find "$work/home-open-setup/.config/pocketops" -maxdepth 0 -perm 700)" ] \
  || fail "config dir is not mode 0700"
[ ! -e "$work/home-quit/.config/pocketops" ] || fail "config dir made without setup"
grep -q "setup" "$work/loop-guard.err" || fail "loop guard says nothing"

# A HOME with a space can't be named in ReadWritePaths= (a space-separated
# list): refuse instead of granting a different path.
export HOME="$work/home with space" STUB_LOG="$work/space.log" STUB_CODES="$work/space.codes"
mkdir -p "$HOME"; : > "$STUB_LOG"; printf '10\n0\n' > "$STUB_CODES"
got=0; PATH="$work/bin:$PATH" sh "$here/launch" 2> "$work/space.err" || got=$?
[ "$got" = 1 ] || fail "space-home: exit $got, want 1"
[ "$(grep -c -- '--unit=pocketops-setup' "$STUB_LOG")" = 0 ] || fail "space-home: setup started"

if [ "$failures" -ne 0 ]; then
  echo "test-launch: $failures failure(s)" >&2
  exit 1
fi
echo "test-launch: all cases passed"
