#!/bin/bash
# PR-D live baseline: forwarding cost through the monban VM with the engine
# on vs fully off (daemon stopped + crmonban nft table removed).
set -u
M="incus exec monban --"
A="incus exec artex --"
T="incus exec target --"
log() { echo; echo "===== $* ====="; }

run_tests() {
  local tag="$1"
  log "$tag: RTT (ping 200x, 10ms interval)"
  $A ping -c 200 -i 0.01 -q 198.18.77.10 | tail -2
  log "$tag: TCP bulk (iperf3, 8s, 2 runs)"
  for i in 1 2; do
    $A iperf3 -c 198.18.77.10 -t 8 --connect-timeout 3000 2>&1 | grep -E "receiver|error" | tail -1
  done
  log "$tag: UDP small packets (iperf3 -u -l 64 -b 0, 6s)"
  $A iperf3 -c 198.18.77.10 -u -l 64 -b 0 -t 6 2>&1 | grep -E "receiver|error" | tail -1
  log "$tag: UDP 1400B (iperf3 -u -l 1400 -b 0, 6s)"
  $A iperf3 -c 198.18.77.10 -u -l 1400 -b 0 -t 6 2>&1 | grep -E "receiver|error" | tail -1
  log "$tag: bans after tests"
  $M /usr/local/bin/crmonban list 2>/dev/null | tail -3
}

log "prep: iperf3 server on target, flush bans"
$T sh -c "pkill iperf3 2>/dev/null; iperf3 -s -D" || true
$M /usr/local/bin/crmonban flush --yes
sleep 1

run_tests "ENGINE ON"
$M /usr/local/bin/crmonban flush --yes

log "switch: stop daemon, save + delete crmonban nft table"
$M sh -c "nft list ruleset > /root/nft_backup.nft
systemctl stop crmonban
nft delete table inet crmonban 2>/dev/null || true
nft list tables"
sleep 1

run_tests "ENGINE OFF"

log "restore: full ruleset + daemon"
$M sh -c "nft flush ruleset; nft -f /root/nft_backup.nft; systemctl start crmonban; sleep 6; systemctl is-active crmonban; nft list tables"
$M /usr/local/bin/crmonban flush --yes

log "sanity: scan -> ban still works"
$A nmap -sS -p 1-50 -T4 198.18.77.10 2>&1 | tail -1
sleep 4
if $M /usr/local/bin/crmonban list 2>/dev/null | grep -q "198.18.66.10"; then
  echo "PASS: lab intact, scan banned"
else
  echo "WARN: scan did not ban - check lab state"
fi
$M /usr/local/bin/crmonban flush --yes
echo "===== DONE ====="
