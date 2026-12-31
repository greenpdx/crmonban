#!/usr/bin/env bash
# Lab test for the CR Monban eBPF programs. Run as root on the Monban VM,
# never on a production box. Needs bpftool, hping3, iproute2, and the BPF LSM
# active (cat /sys/kernel/security/lsm must list bpf).
#
#   make && cargo build --release && sudo ./test_lab.sh
#
# It builds a veth pair into a network namespace called "atk", runs the loader
# on the host end, and checks each XDP and LSM rule. Everything is torn down
# at the end.
set -u
BIN=./target/release/crmonban-bpf
PASS=0; FAIL=0
ok()   { echo "  PASS  $*"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }

stat_of() {  # total for one reason in crmonban_xdp_stats, summed over CPUs
	bpftool -j map lookup pinned /sys/fs/bpf/crmonban_xdp_stats key "$1" 0 0 0 | python3 -c '
import sys, json
d = json.load(sys.stdin)
vals = d.get("formatted", d).get("values", [])
def num(v):
    if isinstance(v, int): return v
    if isinstance(v, list): return int.from_bytes(bytes(int(b, 16) for b in v), "little")
    return int(v, 0)
print(sum(num(x["value"]) for x in vals))'
}
hexle64() { printf '%016x' "$1" | sed 's/../& /g' | awk '{for(i=8;i>0;i--) printf "%s ", $i}'; }

cgid_of() {  # FULL 64-bit cgroup id (kernfs id), what bpf_get_current_cgroup_id
	# returns. `stat -c %i` is only its lower 32 bits: once the kernfs idr slot
	# has been reused the upper-half generation is nonzero and an ino-keyed map
	# entry never matches (this very script's cgroup churn triggers it).
	python3 - "$1" <<'PY'
import ctypes, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
class H(ctypes.Structure):
    _fields_ = [("nbytes", ctypes.c_uint32), ("type", ctypes.c_int32),
                ("h", ctypes.c_uint8 * 8)]
h = H(8, 0)
mid = ctypes.c_int()
if libc.name_to_handle_at(-100, sys.argv[1].encode(), ctypes.byref(h),
                          ctypes.byref(mid), 0):
    raise OSError(ctypes.get_errno(), "name_to_handle_at")
print(struct.unpack("<Q", bytes(h.h))[0])
PY
}

cleanup() {
	systemctl stop crm_test crm_fake 2>/dev/null
	[ -n "${LOADER:-}" ] && kill -TERM "$LOADER" 2>/dev/null; sleep 1
	[ -n "${FAKE:-}" ] && kill "$FAKE" 2>/dev/null
	ip netns del atk 2>/dev/null; ip link del veth0 2>/dev/null
	rmdir /sys/fs/cgroup/crm_test 2>/dev/null
	rm -f /sys/fs/bpf/crmonban_* 2>/dev/null
	rm -rf /tmp/crm_protected
}
trap cleanup EXIT
cleanup

grep -qw bpf /sys/kernel/security/lsm || { echo "BPF LSM not active, add bpf to lsm= and reboot"; exit 1; }

echo "== network setup"
ip netns add atk
ip link add veth0 type veth peer name veth1
ip link set veth1 netns atk
ip addr add 10.66.0.1/24 dev veth0; ip link set veth0 up
ip -n atk addr add 10.66.0.2/24 dev veth1; ip -n atk addr add 10.66.0.3/24 dev veth1
ip -n atk link set veth1 up; ip -n atk link set lo up

echo "== start a fake Monban and protected files"
sleep 1000 & FAKE=$!
mkdir -p /tmp/crm_protected && echo "rules" > /tmp/crm_protected/rules.conf

# Phase 1 runs fully locked. Root in this shell cannot signal the loader, so
# it runs under systemd with --trust-init and is stopped with systemctl,
# the same way it would run in production.
systemd-run --unit crm_test --collect -p WorkingDirectory="$PWD" \
	-p StandardOutput=file:/tmp/crm_events.json -p StandardError=file:/tmp/crm_loader.log \
	"$PWD/$BIN" --obj-dir "$PWD/build" --iface veth0 --xdp-generic --xdp-enforce --syn-per-sec 50 \
	--protect-pid "$FAKE" --protect-path /tmp/crm_protected \
	--enforce-tamper --lock-bpf --trust-init --report-exec
sleep 2
systemctl is-active -q crm_test || { echo "loader died"; cat /tmp/crm_loader.log; exit 1; }
cat /tmp/crm_loader.log

echo "== LSM self-protection"
if bpftool prog list >/dev/null 2>&1; then bad "bpf() not locked"; else ok "bpf() locked for outsiders"; fi
if kill -TERM "$FAKE" 2>/dev/null; then bad "SIGTERM reached protected pid"; else ok "SIGTERM to protected pid denied"; fi
if kill -KILL "$FAKE" 2>/dev/null; then bad "SIGKILL reached protected pid"; else ok "SIGKILL to protected pid denied"; fi
if echo x >> /tmp/crm_protected/rules.conf 2>/dev/null; then bad "write to protected file"; else ok "write to protected file denied"; fi
if rm -f /tmp/crm_protected/rules.conf 2>/dev/null && [ ! -e /tmp/crm_protected/rules.conf ]; then bad "unlink protected file"; else ok "unlink protected file denied"; fi
if cat /tmp/crm_protected/rules.conf >/dev/null 2>&1; then ok "read of protected file still allowed"; else bad "read blocked"; fi
if command -v strace >/dev/null; then
	if timeout 2 strace -p "$FAKE" 2>/dev/null; then bad "ptrace attached"; else ok "ptrace denied"; fi
else echo "  SKIP  ptrace (install strace)"; fi
if ip link set dev veth0 xdp off 2>/dev/null && ! ip link show veth0 | grep -q xdp; then bad "XDP removed by netlink"; else ok "XDP link survives ip link xdp off"; fi
grep -q '"tamper"' /tmp/crm_events.json && ok "tamper events reported" || bad "no tamper events"

echo "== restart without bpf lock for map tests"
systemctl stop crm_test; sleep 1
rm -f /sys/fs/bpf/crmonban_*
kill -0 "$FAKE" 2>/dev/null || { sleep 1000 & FAKE=$!; }
for i in $(seq 10 30); do ip addr add 10.66.0.$i/24 dev veth0; done   # targets for the sweep
$BIN --iface veth0 --xdp-generic --xdp-enforce --syn-per-sec 50 --allow 10.66.0.3/32 \
	--heavy-pps 500 --scan-ports 25 --scan-hosts 10 \
	--protect-pid "$FAKE" --report-exec > /tmp/crm_events.json 2>/tmp/crm_loader.log &
LOADER=$!
sleep 2

echo "== XDP pre-filter"
base=$(stat_of 7)
ip netns exec atk hping3 -c 20 -i u1000 -p 80 10.66.0.1 >/dev/null 2>&1          # no flags, null scan
ip netns exec atk hping3 -c 20 -i u1000 -p 80 -F -P -U 10.66.0.1 >/dev/null 2>&1  # xmas
[ "$(stat_of 7)" -ge $((base+40)) ] && ok "null and xmas scans dropped" || bad "tcp_flags count $(stat_of 7)"

base=$(stat_of 8)
ip netns exec atk hping3 -c 500 -i u100 -S -p 80 10.66.0.1 >/dev/null 2>&1
[ "$(stat_of 8)" -gt "$base" ] && ok "SYN rate limit hit" || bad "SYN rate never hit"
sleep 1; grep -q syn_flood /tmp/crm_events.json && ok "syn_flood event sent" || bad "no syn_flood event"

base=$(stat_of 1)
ip netns exec atk hping3 -c 500 -i u100 -S -a 10.66.0.3 -p 80 10.66.0.1 >/dev/null 2>&1
[ "$(stat_of 1)" -gt "$base" ] && ok "allowlisted source passes the rate limit" || bad "allowlist not hit"

# Ban the attacker the same way Monban's src/ebpf.rs does.
bpftool map update pinned /sys/fs/bpf/crmonban_blacklist key 0x0a 0x42 0x00 0x02 value 0x01
if ip netns exec atk ping -c 2 -W 1 -I 10.66.0.2 10.66.0.1 >/dev/null 2>&1; then bad "banned source got through"; else ok "banned source dropped"; fi
ip netns exec atk ping -c 1 -W 1 -I 10.66.0.3 10.66.0.1 >/dev/null 2>&1 && ok "other source unaffected" || bad "other source blocked"
bpftool map delete pinned /sys/fs/bpf/crmonban_blacklist key 0x0a 0x42 0x00 0x02

echo "== XDP sketches"
ip netns exec atk hping3 -c 60 -i u20000 -S --scan 1-60 10.66.0.1 >/dev/null 2>&1 \
	|| ip netns exec atk bash -c 'for p in $(seq 1 60); do timeout 0.2 bash -c "</dev/tcp/10.66.0.1/$p" 2>/dev/null; done'
sleep 2
grep -q '"port_scan"' /tmp/crm_events.json && ok "port scan reported" || bad "no port_scan event"
grep '"port_scan"' /tmp/crm_events.json | head -1

for i in $(seq 10 30); do ip netns exec atk hping3 -c 1 -S -p 445 10.66.0.$i >/dev/null 2>&1; done
sleep 2
grep -q '"host_sweep"' /tmp/crm_events.json && ok "host sweep reported" || bad "no host_sweep event"

ip netns exec atk hping3 -c 3000 -i u200 -A -p 443 10.66.0.1 >/dev/null 2>&1   # bare ACKs, about 5000 pps
sleep 2
grep -q '"heavy_hitter"' /tmp/crm_events.json && ok "heavy hitter reported" || bad "no heavy_hitter event"

ip netns exec atk hping3 -c 3000 -i u200 -S --rand-source -p 80 10.66.0.1 >/dev/null 2>&1   # spoofed SYN flood
sleep 2
python3 - <<'PY' && ok "spoofed flood shows in distinct_src and syn_to_ack" || bad "traffic totals did not show the flood"
import json
rows = [json.loads(l) for l in open("/tmp/crm_events.json") if '"traffic"' in l]
peak = max(rows, key=lambda r: r["distinct_src"])
print("     peak interval", {k: peak[k] for k in ("pps", "syn_ps", "ack_only_ps", "distinct_src", "syn_to_ack")})
raise SystemExit(0 if peak["distinct_src"] > 500 and peak["syn_to_ack"] > 10 else 1)
PY

echo "== host flow guard (per cgroup allowlist)"
mkdir -p /sys/fs/cgroup/crm_test
CGID=$(cgid_of /sys/fs/cgroup/crm_test)
CG=$(hexle64 "$CGID")
# `key hex`: without the keyword bpftool parses each byte as a C number, so
# a byte like "2b" fails and the policy write silently never happens (the
# same trap src/ebpf.rs::map_key_hex documents for the blacklist).
bpftool map update pinned /sys/fs/bpf/crmonban_conn_policy key hex $CG value hex 01
# allow 10.66.0.2 port 22: key = cgid(8) addr(16) port(2, LE host order) family(2) pad(4)
bpftool map update pinned /sys/fs/bpf/crmonban_conn_allow key hex $CG \
	0a 42 00 02 0 0 0 0 0 0 0 0 0 0 0 0  16 00  02 00  0 0 0 0 value hex 01
in_cg() { bash -c "echo \$\$ > /sys/fs/cgroup/crm_test/cgroup.procs; $*"; }
if in_cg "timeout 2 bash -c '</dev/tcp/10.66.0.2/80'" 2>/dev/null; then :; fi
grep -q '"connect_denied".*"dport":80\|"dport":80.*connect_denied' /tmp/crm_events.json \
	&& ok "connect to port 80 from policy cgroup denied" || bad "no connect_denied event for port 80"
in_cg "timeout 2 bash -c '</dev/tcp/10.66.0.2/22'" 2>&1 | grep -q "Operation not permitted" \
	&& bad "allowed port 22 was denied" || ok "allowed port 22 not denied by policy"

echo "== exec reporting"
in_cg "sh -c true"
sleep 1; grep -q '"exec"' /tmp/crm_events.json && ok "exec events reported" || bad "no exec events"


echo "== cgroup trust (Monban in a slice, no pid passed)"
# The map-test loader runs as a plain background process, not a unit: stop it
# by pid. (It used to be left running; the moment the phase below locked bpf()
# it died mid-poll with a confusing EPERM in the log.) SIGTERM, not SIGINT: a
# non-interactive shell starts background jobs with SIGINT ignored, so -INT
# never reaches the handler and the wait below hangs forever.
kill -TERM "$LOADER" 2>/dev/null; wait "$LOADER" 2>/dev/null; LOADER=
sleep 1
rm -f /sys/fs/bpf/crmonban_*
systemd-run --unit crm_fake --slice crm_lab.slice --collect sleep 1000
sleep 1
systemd-run --unit crm_test --slice crm_lab.slice --collect -p WorkingDirectory="$PWD" \
	-p StandardOutput=file:/tmp/crm_events.json -p StandardError=file:/tmp/crm_loader.log \
	"$PWD/$BIN" --obj-dir "$PWD/build" --trust-cgroup crm_lab.slice \
	--trust-init --enforce-tamper --lock-bpf
sleep 2
systemctl is-active -q crm_test || { echo "loader died"; cat /tmp/crm_loader.log; }
FPID=$(systemctl show -p MainPID --value crm_fake)
if kill -TERM "$FPID" 2>/dev/null; then bad "signal reached process in trusted slice"; else ok "signal to process in trusted slice denied"; fi
if echo $$ > /sys/fs/cgroup/crm_lab.slice/crm_fake.service/cgroup.procs 2>/dev/null; then
	bad "moved a shell into the trusted cgroup"
else ok "moving into the trusted cgroup denied"; fi
if echo 1 > /sys/fs/cgroup/crm_lab.slice/crm_fake.service/cgroup.freeze 2>/dev/null; then
	bad "froze the trusted cgroup"
else ok "freezing the trusted cgroup denied"; fi
if bpftool prog list >/dev/null 2>&1; then bad "bpf() open outside the slice"; else ok "bpf() locked outside the slice"; fi
systemd-run --slice crm_lab.slice --wait --quiet -p StandardOutput=null bpftool prog list \
	&& ok "bpftool works inside the trusted slice" || bad "bpftool denied inside the slice"
systemctl restart crm_fake; sleep 1
FPID=$(systemctl show -p MainPID --value crm_fake)
if kill -TERM "$FPID" 2>/dev/null; then bad "restarted process not protected"; else ok "restarted process still protected"; fi
systemctl stop crm_fake crm_test

echo
echo "passed $PASS, failed $FAIL"
echo "events in /tmp/crm_events.json, loader log in /tmp/crm_loader.log"
