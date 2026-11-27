#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Censor lab: runs Rahyab's desync strategies through a model DPI middlebox
# (internal/censorlab) in private network namespaces. No root needed: it
# uses an unprivileged user namespace (unshare -r).
#
#   client netns  c0 10.77.0.1 ── r0 [censor bridge] r1 ── s0 10.77.0.2  server netns
#
#   scripts/censor-lab.sh [go test flags...]      e.g.  scripts/censor-lab.sh -test.v
#
# Writes a Markdown matrix to $RAHYAB_LAB_REPORT (default: dist/censor-lab.md).
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" != "--inside" ]; then
  command -v unshare >/dev/null && command -v ip >/dev/null && command -v nsenter >/dev/null || {
    echo "needs unshare, nsenter (util-linux) and ip (iproute2)" >&2; exit 1; }
  mkdir -p dist
  BIN=$(mktemp -d)/censorlab.test
  go test -c -o "$BIN" ./internal/censorlab
  export RAHYAB_LAB_REPORT=${RAHYAB_LAB_REPORT:-$PWD/dist/censor-lab.md}
  # Ubuntu 24.04+ restricts unprivileged user namespaces through AppArmor.
  if ! unshare -rn true 2>/dev/null; then
    if [ -w /proc/sys/kernel/apparmor_restrict_unprivileged_userns ] || command -v sudo >/dev/null; then
      echo "enabling unprivileged user namespaces (AppArmor)" >&2
      sudo sysctl -qw kernel.apparmor_restrict_unprivileged_userns=0 || true
    fi
  fi
  exec unshare -rn "$0" --inside "$BIN" "$@"
fi

# --- inside the new user + network namespace (we are "root" here) ---
shift
BIN=$1; shift
unshare -n sleep 3600 & RPID=$!
unshare -n sleep 3600 & SPID=$!
trap 'kill $RPID $SPID 2>/dev/null || true' EXIT
for _ in $(seq 50); do
  [ "$(readlink /proc/$RPID/ns/net)" != "$(readlink /proc/self/ns/net)" ] &&
  [ "$(readlink /proc/$SPID/ns/net)" != "$(readlink /proc/self/ns/net)" ] && break
  sleep 0.05
done

ip link set lo up
ip link add c0 type veth peer name r0 netns "$RPID"
nsenter -t "$RPID" -n ip link add r1 type veth peer name s0 netns "$SPID"
ip addr add 10.77.0.1/24 dev c0
ip link set c0 up
nsenter -t "$RPID" -n sh -c 'ip link set lo up && ip link set r0 up && ip link set r1 up'
nsenter -t "$SPID" -n sh -c 'ip link set lo up && ip addr add 10.77.0.2/24 dev s0 && ip link set s0 up'

RAHYAB_LAB_ROUTER_PID=$RPID RAHYAB_LAB_SERVER_PID=$SPID "$BIN" -test.run '^TestLab' -test.count=1 "$@"
