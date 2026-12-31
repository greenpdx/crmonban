#!/bin/bash
# PR-B spoof test: a blindly spoofed single packet that matches a critical DPI
# pattern must be dropped but must NOT ban the spoofed address.
set -u
M="incus exec monban --"
A="incus exec artex --"
SPOOFED="198.18.66.99"
log() { echo; echo "===== $* ====="; }

log "prep: clean slate"
$M /usr/local/bin/crmonban flush --yes
$A sh -c 'printf "EXFILTEST-99999" > /tmp/exfil.bin'

log "spoof 1: single spoofed PSH+ACK with EXFILTEST payload -> target:80"
$A hping3 -c 1 -P -A -p 80 -s 40123 -a $SPOOFED -d 15 -E /tmp/exfil.bin 198.18.77.10
sleep 3

log "spoof 2: same again (the reflected RST from packet 1 must not have granted two-way)"
$A hping3 -c 1 -P -A -p 80 -s 40124 -a $SPOOFED -d 15 -E /tmp/exfil.bin 198.18.77.10
sleep 3

log "verdict: spoofed address must NOT be banned"
$M /usr/local/bin/crmonban list
if $M /usr/local/bin/crmonban list 2>/dev/null | grep -q "$SPOOFED"; then
  echo "FAIL: spoofed source $SPOOFED was banned (ban amplification)"
else
  echo "PASS: spoofed source $SPOOFED not banned"
fi

log "journal: expect 'one-way flow — dropped, not banned' for $SPOOFED"
$M sh -c "journalctl -u crmonban --since '-3 min' --no-pager | grep -i 'one-way\|exfil' | head -6"

log "control: real two-way exfil from artex must still ban"
$A bash -c 'exec 3<>/dev/tcp/198.18.77.10/80; printf "EXFILTEST-12345\r\n" >&3; timeout 2 cat <&3 >/dev/null; exec 3<&-' || true
sleep 4
if $M /usr/local/bin/crmonban list 2>/dev/null | grep -q "198.18.66.10"; then
  echo "PASS: real (handshaked) exfil source still banned"
else
  echo "FAIL: real exfil source not banned - gate too strict"
fi
$M /usr/local/bin/crmonban flush --yes
echo; echo "===== DONE ====="
