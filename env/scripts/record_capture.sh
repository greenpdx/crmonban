#!/bin/bash
# Record the PR-D baseline capture on the monban VM while generating the
# traffic mix the plan asks for: nmap scan, HTTP, EXFILTEST, ET download.
set -u
M="incus exec monban --"
A="incus exec artex --"
log() { echo; echo "===== $* ====="; }

log "clean slate"
$M /usr/local/bin/crmonban flush --yes

log "start tcpdumps (LAN enp6s0 + WAN enp5s0)"
$M sh -c "rm -f /root/lab_lan.pcap /root/lab_wan.pcap
nohup tcpdump -i enp6s0 -s 0 -c 120000 -w /root/lab_lan.pcap >/root/td_lan.log 2>&1 &
nohup tcpdump -i enp5s0 -s 0 -c 120000 -w /root/lab_wan.pcap >/root/td_wan.log 2>&1 &
sleep 2"

log "traffic 1: HTTP requests artex -> target (200x)"
$A sh -c 'for i in $(seq 1 200); do curl -s -o /dev/null --max-time 2 http://198.18.77.10/; done' || true

log "traffic 2: nmap SYN scan artex -> monban+target"
$A nmap -sS -p 1-200 -T4 198.18.77.10 2>&1 | tail -2 || true
sleep 3
$M /usr/local/bin/crmonban flush --yes

log "traffic 3: EXFILTEST (DPI critical pattern, real handshake)"
$A bash -c 'exec 3<>/dev/tcp/198.18.77.10/80; printf "EXFILTEST-12345\r\n" >&3; timeout 2 cat <&3 >/dev/null; exec 3<&-' || true
sleep 2
$M /usr/local/bin/crmonban flush --yes

log "traffic 4: more HTTP with varied URIs"
$A sh -c 'for i in $(seq 1 100); do curl -s -o /dev/null --max-time 2 "http://198.18.77.10/?page=$i&q=search+term+$i"; done' || true

log "traffic 5: ET rules download on monban (WAN)"
$M /usr/local/bin/crmonban rules update 2>&1 | tail -2 || true

log "traffic 6: UDP + ICMP mix"
$A sh -c 'for i in $(seq 1 50); do echo ping | timeout 1 bash -c "cat > /dev/udp/198.18.77.10/53" 2>/dev/null; done; ping -c 20 -i 0.2 198.18.77.10 | tail -1' || true

log "stop tcpdumps, final flush"
sleep 2
$M sh -c "pkill -INT tcpdump; sleep 2; ls -la /root/lab_*.pcap"
$M /usr/local/bin/crmonban flush --yes
echo "===== DONE ====="
