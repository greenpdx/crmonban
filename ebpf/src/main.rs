//! crmonban-bpf, loader and event reader for the CR Monban eBPF programs.
//!
//! Loads build/xdp_prefilter.bpf.o and build/lsm_guard.bpf.o, pins their maps
//! in /sys/fs/bpf (so the existing src/ebpf.rs MapFile path keeps working),
//! attaches XDP to the WAN interface and the LSM hooks, fills the protection
//! maps, then prints every event as one JSON line on stdout for Monban.
//!
//! Programs stay attached only while this process runs. That is on purpose.
//! The XDP attachment is a bpf_link, so `ip link set dev X xdp off` cannot
//! remove it, and with lock_bpf on nobody else can call bpf() to detach it.

use anyhow::{Context, Result, bail};
use aya::{
    Btf, Ebpf, EbpfLoader, Pod,
    maps::{Array, HashMap, MapData, RingBuf},
    programs::{Lsm, Xdp, XdpFlags},
};
use clap::Parser;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use tokio::io::unix::AsyncFd;

const PIN_DIR: &str = "/sys/fs/bpf";

// These mirror bpf/common.h and the structs in the .bpf.c files. Keep in step.

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct XdpCfg {
    enforce: u32,
    syn_per_sec: u32,
    drop_malformed: u32,
    slot: u32,
    heavy_pkts: u32,
    port_scan_nz: u32,
    host_scan_nz: u32,
    card_window_s: u32,
}
unsafe impl Pod for XdpCfg {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GuardCfg {
    enforce_tamper: u32,
    lock_bpf: u32,
    report_exec: u32,
    report_connect: u32,
}
unsafe impl Pod for GuardCfg {}

#[repr(C)]
#[derive(Clone, Copy)]
struct InodeKey {
    ino: u64,
    dev: u32,
    pad: u32,
}
unsafe impl Pod for InodeKey {}

#[repr(C)]
#[derive(Clone, Copy)]
struct XdpEvent {
    kind: u32,
    family: u32,
    saddr: [u8; 16],
    ts_ns: u64,
    key: u64,
    value: u32,
    pad: u32,
}

const CMS_D: usize = 4;
const CMS_W: usize = 2048;
const BLOOM_WORDS: usize = 8192 / 64;
const CARD_M: u32 = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct Cms {
    c: [[u32; CMS_W]; CMS_D],
    bloom: [u64; BLOOM_WORDS],
}
unsafe impl Pod for Cms {}

#[repr(C)]
#[derive(Clone, Copy)]
struct Traffic {
    pkts: u64,
    bytes: u64,
    syn: u64,
    ack_only: u64,
    udp: u64,
    icmp: u64,
    src_hll: [u8; 256],
}
unsafe impl Pod for Traffic {}

#[repr(C)]
#[derive(Clone, Copy)]
struct Card {
    start_ns: u64,
    ports: [u8; 64],
    hosts: [u8; 64],
    nz_ports: u16,
    nz_hosts: u16,
    reported: u8,
    pad: [u8; 3],
}
unsafe impl Pod for Card {}

// Must match the C structs in bpf/common.h. The build fails if they drift.
const _: () = assert!(std::mem::size_of::<XdpCfg>() == 32);
const _: () = assert!(std::mem::size_of::<XdpEvent>() == 48);
const _: () = assert!(std::mem::size_of::<Traffic>() == 304);
const _: () = assert!(std::mem::size_of::<Card>() == 144);
const _: () = assert!(std::mem::size_of::<GuardEvent>() == 152);
const _: () = assert!(std::mem::size_of::<Cms>() == CMS_D * CMS_W * 4 + BLOOM_WORDS * 8);

/// Nonzero registers expected after n distinct items in m registers.
/// The kernel compares against this, so it needs no floating point.
fn nz_threshold(n: u32, m: u32) -> u32 {
    if n == 0 {
        return 0;
    }
    let m = m as f64;
    (m * (1.0 - (-(n as f64) / m).exp())).ceil() as u32
}

/// HyperLogLog estimate, with linear counting for small values.
fn hll_estimate(regs: &[u8]) -> f64 {
    let m = regs.len() as f64;
    let alpha = match regs.len() {
        16 => 0.673,
        32 => 0.697,
        64 => 0.709,
        _ => 0.7213 / (1.0 + 1.079 / m),
    };
    let sum: f64 = regs.iter().map(|&r| 2f64.powi(-(r as i32))).sum();
    let zeros = regs.iter().filter(|&&r| r == 0).count() as f64;
    let e = alpha * m * m / sum;
    if e <= 2.5 * m && zeros > 0.0 { m * (m / zeros).ln() } else { e }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GuardEvent {
    kind: u32,
    pid: u32,
    ppid: u32,
    uid: u32,
    cgroup_id: u64,
    family: u32,
    dport: u16,
    detail: u16,
    daddr: [u8; 16],
    comm: [u8; 16],
    pcomm: [u8; 16],
    file: [u8; 64],
    ts_ns: u64,
}

const XDP_REASONS: [&str; 10] = [
    "pass", "allowlist", "block_v4", "block_v6", "malformed", "bad_src",
    "tiny_frag", "tcp_flags", "syn_rate", "monitor_only",
];

#[derive(Parser)]
#[command(about = "Load and run the CR Monban eBPF programs")]
struct Args {
    /// Directory with xdp_prefilter.bpf.o and lsm_guard.bpf.o
    #[arg(long, default_value = "build")]
    obj_dir: PathBuf,

    /// Interface for the XDP pre-filter (WAN tier). Leave out on a host-tier box.
    #[arg(long)]
    iface: Option<String>,

    /// Use generic (skb) XDP, for veth or NICs without native XDP
    #[arg(long)]
    xdp_generic: bool,

    /// Drop for real. Without this the XDP filter only counts.
    #[arg(long)]
    xdp_enforce: bool,

    /// SYNs per source per second, 0 turns the limit off
    #[arg(long, default_value_t = 200)]
    syn_per_sec: u32,

    /// Packets per source per second to report a heavy hitter, 0 turns it off
    #[arg(long, default_value_t = 2000)]
    heavy_pps: u32,

    /// Distinct ports from one source to report a port scan, 0 turns it off
    #[arg(long, default_value_t = 25)]
    scan_ports: u32,

    /// Distinct destination hosts from one source to report a host sweep, 0 turns it off
    #[arg(long, default_value_t = 15)]
    scan_hosts: u32,

    /// Seconds a source's scan counts build up before they reset
    #[arg(long, default_value_t = 300)]
    scan_window_secs: u32,

    /// Sketch interval in milliseconds. Traffic totals are printed once per interval
    #[arg(long, default_value_t = 1000)]
    interval_ms: u64,

    /// Do not drop malformed headers, bad TCP flags or tiny fragments
    #[arg(long)]
    keep_malformed: bool,

    /// CIDRs that are never filtered, such as 10.0.0.0/8 or fd00::/8
    #[arg(long = "allow")]
    allow: Vec<String>,

    /// Skip the LSM guard (XDP only)
    #[arg(long)]
    no_lsm: bool,

    /// PIDs to protect (Monban itself). This loader always protects itself.
    #[arg(long = "protect-pid")]
    protect_pid: Vec<u32>,

    /// cgroup v2 to trust and protect, with everything below it. A path under
    /// /sys/fs/cgroup or a name like crmonban.slice. Use a slice, not a service,
    /// because systemd gives a service a new cgroup id each time it restarts.
    #[arg(long = "trust-cgroup")]
    trust_cgroup: Vec<String>,

    /// Trust pid 1 (systemd) so systemctl stop and systemd's own bpf() calls work.
    /// Safer to leave off and stop Monban through its own authenticated IPC.
    #[arg(long)]
    trust_init: bool,

    /// Files or directories to protect from writes, deletes and renames
    #[arg(long = "protect-path")]
    protect_path: Vec<PathBuf>,

    /// Deny tamper attempts. Without this they are only reported.
    #[arg(long)]
    enforce_tamper: bool,

    /// Only protected processes and their children may call bpf()
    #[arg(long)]
    lock_bpf: bool,

    /// Report every exec
    #[arg(long)]
    report_exec: bool,

    /// Report every outbound connect, not only denied ones
    #[arg(long)]
    report_connect: bool,
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn ip_string(family: u32, a: &[u8; 16]) -> String {
    if family == 4 {
        Ipv4Addr::new(a[0], a[1], a[2], a[3]).to_string()
    } else {
        Ipv6Addr::from(*a).to_string()
    }
}

/// Kernel dev_t is (major << 20) | minor, unlike the st_dev that stat returns.
fn kernel_dev(st_dev: u64) -> u32 {
    let major = libc::major(st_dev as libc::dev_t) as u32;
    let minor = libc::minor(st_dev as libc::dev_t) as u32;
    (major << 20) | minor
}

/// The full 64-bit cgroup id of a cgroup v2 directory — what
/// `bpf_get_current_cgroup_id()` returns in the kernel: the kernfs node id,
/// read from the directory's file handle. The inode number is only its lower
/// 32 bits; once a kernfs idr slot has been reused (cgroups are created and
/// removed all the time) the upper-half GENERATION is nonzero, and a map entry
/// keyed by the bare inode never matches again. Found in the lab: the conn
/// policy keyed by `stat -c %i` silently stopped matching mid-test.
fn cgroup_full_id(path: &Path) -> Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct FileHandle8 {
        handle_bytes: u32,
        handle_type: i32,
        f_handle: [u8; 8],
    }
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut fh = FileHandle8 { handle_bytes: 8, handle_type: 0, f_handle: [0; 8] };
    let mut mount_id: libc::c_int = 0;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            libc::AT_FDCWD,
            cpath.as_ptr(),
            &mut fh as *mut FileHandle8 as *mut libc::c_void,
            &mut mount_id as *mut libc::c_int,
            0,
        )
    };
    if rc != 0 {
        bail!(
            "name_to_handle_at({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(u64::from_le_bytes(fh.f_handle))
}

/// Find a cgroup v2 directory and return its full 64-bit id.
fn cgroup_id(name: &str) -> Result<(u64, PathBuf)> {
    let root = Path::new("/sys/fs/cgroup");
    let candidates: Vec<PathBuf> = if name.starts_with('/') {
        vec![PathBuf::from(name)]
    } else {
        vec![root.join(name), root.join("system.slice").join(name)]
    };
    for c in candidates {
        if let Ok(meta) = std::fs::metadata(&c) {
            if !meta.is_dir() {
                continue;
            }
            if c.canonicalize()? == root.canonicalize()? {
                bail!("refusing to trust the root cgroup, that would trust every process");
            }
            let _ = meta; // existence checked above; the id comes from the handle
            return Ok((cgroup_full_id(&c)?, c));
        }
    }
    bail!("cgroup {name} not found under {}", root.display())
}

fn protect_inode(map: &mut HashMap<&mut MapData, InodeKey, u8>, path: &Path) -> Result<usize> {
    let meta = std::fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let key = InodeKey { ino: meta.ino(), dev: kernel_dev(meta.dev()), pad: 0 };
    map.insert(key, 1, 0)?;
    let mut n = 1;
    if meta.is_dir() {
        for entry in std::fs::read_dir(path)? {
            n += protect_inode(map, &entry?.path())?;
        }
    }
    Ok(n)
}

fn load(path: &Path) -> Result<Ebpf> {
    EbpfLoader::new()
        .map_pin_path(PIN_DIR)
        .load_file(path)
        .with_context(|| format!("loading {}", path.display()))
}

fn setup_xdp(args: &Args, iface: &str) -> Result<Ebpf> {
    let mut bpf = load(&args.obj_dir.join("xdp_prefilter.bpf.o"))?;

    let cfg = XdpCfg {
        enforce: args.xdp_enforce as u32,
        syn_per_sec: args.syn_per_sec,
        drop_malformed: !args.keep_malformed as u32,
        slot: 0,
        heavy_pkts: ((args.heavy_pps as u64 * args.interval_ms) / 1000).max(1) as u32
            * (args.heavy_pps > 0) as u32,
        port_scan_nz: nz_threshold(args.scan_ports, CARD_M),
        host_scan_nz: nz_threshold(args.scan_hosts, CARD_M),
        card_window_s: args.scan_window_secs,
    };
    eprintln!(
        "sketch thresholds heavy={} pkts/interval port_scan={} regs host_sweep={} regs",
        cfg.heavy_pkts, cfg.port_scan_nz, cfg.host_scan_nz
    );
    let mut cfg_map: Array<_, XdpCfg> = Array::try_from(bpf.map_mut("crmonban_xdp_cfg").unwrap())?;
    cfg_map.set(0, cfg, 0)?;

    for cidr in &args.allow {
        let (addr, len) = cidr.split_once('/').unwrap_or((cidr, ""));
        if let Ok(v4) = addr.parse::<Ipv4Addr>() {
            let len: u32 = if len.is_empty() { 32 } else { len.parse()? };
            let mut m: aya::maps::lpm_trie::LpmTrie<_, u32, u8> =
                aya::maps::lpm_trie::LpmTrie::try_from(bpf.map_mut("crmonban_allow4").unwrap())?;
            m.insert(&aya::maps::lpm_trie::Key::new(len, u32::from_ne_bytes(v4.octets())), 1, 0)?;
        } else if let Ok(v6) = addr.parse::<Ipv6Addr>() {
            let len: u32 = if len.is_empty() { 128 } else { len.parse()? };
            let mut m: aya::maps::lpm_trie::LpmTrie<_, [u8; 16], u8> =
                aya::maps::lpm_trie::LpmTrie::try_from(bpf.map_mut("crmonban_allow6").unwrap())?;
            m.insert(&aya::maps::lpm_trie::Key::new(len, v6.octets()), 1, 0)?;
        } else {
            bail!("bad --allow value {cidr}");
        }
    }

    let flags = if args.xdp_generic { XdpFlags::SKB_MODE } else { XdpFlags::default() };
    let prog: &mut Xdp = bpf.program_mut("crmonban_xdp").unwrap().try_into()?;
    prog.load()?;
    prog.attach(iface, flags).with_context(|| format!("attaching XDP to {iface}"))?;
    eprintln!("xdp attached to {iface}, enforce={}", args.xdp_enforce);
    Ok(bpf)
}

fn setup_lsm(args: &Args) -> Result<Ebpf> {
    let lsms = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if !lsms.split(',').any(|l| l.trim() == "bpf") {
        bail!("BPF LSM is not active (lsm list is {lsms:?}). Add bpf to lsm= on the kernel command line");
    }

    let mut bpf = load(&args.obj_dir.join("lsm_guard.bpf.o"))?;

    let mut pids: HashMap<_, u32, u8> = HashMap::try_from(bpf.map_mut("crmonban_protected_pids").unwrap())?;
    pids.insert(std::process::id(), 1, 0)?;
    for p in &args.protect_pid {
        pids.insert(*p, 1, 0)?;
    }
    if args.trust_init {
        pids.insert(1, 2, 0)?;
    }

    let mut cgroups: HashMap<_, u64, u8> = HashMap::try_from(bpf.map_mut("crmonban_trusted_cgroups").unwrap())?;
    for name in &args.trust_cgroup {
        let (id, path) = cgroup_id(name)?;
        cgroups.insert(id, 1, 0)?;
        eprintln!("trusting cgroup {} (id {id})", path.display());
    }
    if !args.trust_cgroup.is_empty() && args.enforce_tamper && !args.trust_init {
        eprintln!(
            "warning: without --trust-init, systemd cannot move a restarted Monban into the \
             trusted cgroup, so a restart will fail until this loader stops"
        );
    }

    let mut inodes: HashMap<_, InodeKey, u8> =
        HashMap::try_from(bpf.map_mut("crmonban_protected_inodes").unwrap())?;
    let mut n = 0;
    for p in &args.protect_path {
        n += protect_inode(&mut inodes, p)?;
    }
    // The pinned map files too, so nobody can unpin them.
    n += protect_inode(&mut inodes, Path::new(PIN_DIR)).unwrap_or(0);
    eprintln!("protecting {} pids and {n} inodes", args.protect_pid.len() + 1);

    let btf = Btf::from_sys_fs()?;
    let hooks = [
        ("crmonban_task_kill", "task_kill"),
        ("crmonban_ptrace", "ptrace_access_check"),
        ("crmonban_file_open", "file_open"),
        ("crmonban_unlink", "inode_unlink"),
        ("crmonban_rename", "inode_rename"),
        ("crmonban_connect", "socket_connect"),
        ("crmonban_exec", "bprm_check_security"),
        ("crmonban_bpf", "bpf"),
    ];
    for (name, hook) in hooks {
        let prog: &mut Lsm = bpf.program_mut(name).unwrap().try_into()?;
        prog.load(hook, &btf).with_context(|| format!("loading {name}"))?;
        prog.attach().with_context(|| format!("attaching {name}"))?;
    }

    // Config goes in last, so bpf() is locked only after everything is attached.
    let cfg = GuardCfg {
        enforce_tamper: args.enforce_tamper as u32,
        lock_bpf: args.lock_bpf as u32,
        report_exec: args.report_exec as u32,
        report_connect: args.report_connect as u32,
    };
    let mut cfg_map: Array<_, GuardCfg> = Array::try_from(bpf.map_mut("crmonban_guard_cfg").unwrap())?;
    cfg_map.set(0, cfg, 0)?;
    eprintln!("lsm guard attached, enforce_tamper={} lock_bpf={}", args.enforce_tamper, args.lock_bpf);
    Ok(bpf)
}

fn print_xdp_event(bpf: &Ebpf, d: &[u8]) {
    if d.len() < std::mem::size_of::<XdpEvent>() {
        return;
    }
    let e: XdpEvent = unsafe { std::ptr::read_unaligned(d.as_ptr() as *const XdpEvent) };
    let src = ip_string(e.family, &e.saddr);
    let mut v = serde_json::json!({"src": src, "ts_ns": e.ts_ns});
    match e.kind {
        1 => {
            v["event"] = "syn_flood".into();
            v["syns_this_second"] = e.value.into();
        }
        6 => {
            v["event"] = "heavy_hitter".into();
            v["packets_this_interval"] = e.value.into();
        }
        7 | 8 => {
            let ports = e.kind == 7;
            v["event"] = (if ports { "port_scan" } else { "host_sweep" }).into();
            v["registers"] = e.value.into();
            // Full HLL estimate from the source's registers.
            if let Some(m) = bpf.map("crmonban_src_card") {
                if let Ok(cards) = HashMap::<_, u64, Card>::try_from(m) {
                    if let Ok(c) = cards.get(&e.key, 0) {
                        v["distinct_ports"] = (hll_estimate(&c.ports).round() as u64).into();
                        v["distinct_hosts"] = (hll_estimate(&c.hosts).round() as u64).into();
                        v["window_ns"] = e.ts_ns.saturating_sub(c.start_ns).into();
                    }
                }
            }
        }
        _ => return,
    }
    if e.family == 6 {
        v["note"] = "v6 sources are counted per /64".into();
    }
    println!("{v}");
}

/// Flip the sketch slot, then read and clear the slot the kernel just left.
fn rotate_sketches(bpf: &mut Ebpf, interval_ms: u64) -> Result<()> {
    let mut cfg_map: Array<_, XdpCfg> = Array::try_from(bpf.map_mut("crmonban_xdp_cfg").unwrap())?;
    let mut cfg = cfg_map.get(&0, 0)?;
    let old = cfg.slot & 1;
    cfg.slot = old ^ 1;
    cfg_map.set(0, cfg, 0)?;
    // Let packets already running on other CPUs finish with the old slot.
    std::thread::sleep(std::time::Duration::from_millis(2));

    let mut traffic: aya::maps::PerCpuArray<_, Traffic> =
        aya::maps::PerCpuArray::try_from(bpf.map_mut("crmonban_traffic").unwrap())?;
    let per_cpu = traffic.get(&old, 0)?;
    let mut t: Traffic = unsafe { std::mem::zeroed() };
    for c in per_cpu.iter() {
        t.pkts += c.pkts;
        t.bytes += c.bytes;
        t.syn += c.syn;
        t.ack_only += c.ack_only;
        t.udp += c.udp;
        t.icmp += c.icmp;
        for (a, b) in t.src_hll.iter_mut().zip(c.src_hll.iter()) {
            *a = (*a).max(*b);
        }
    }
    let ncpu = aya::util::nr_cpus().map_err(|(_, e)| e)?;
    let zero: Traffic = unsafe { std::mem::zeroed() };
    traffic.set(old, aya::maps::PerCpuValues::try_from(vec![zero; ncpu])?, 0)?;

    let mut cms: Array<_, Cms> = Array::try_from(bpf.map_mut("crmonban_cms").unwrap())?;
    let empty: Box<Cms> = unsafe { Box::new_zeroed().assume_init() };
    cms.set(old, &*empty, 0)?;

    let secs = interval_ms as f64 / 1000.0;
    let distinct = if t.pkts == 0 { 0.0 } else { hll_estimate(&t.src_hll) };
    println!(
        "{}",
        serde_json::json!({
            "event": "traffic",
            "interval_ms": interval_ms,
            "pps": (t.pkts as f64 / secs).round(),
            "bps": (t.bytes as f64 * 8.0 / secs).round(),
            "syn_ps": (t.syn as f64 / secs).round(),
            "ack_only_ps": (t.ack_only as f64 / secs).round(),
            "udp_ps": (t.udp as f64 / secs).round(),
            "icmp_ps": (t.icmp as f64 / secs).round(),
            "distinct_src": distinct.round(),
            // Many SYNs with few bare ACKs means handshakes are not finishing.
            "syn_to_ack": if t.ack_only == 0 { t.syn as f64 } else { t.syn as f64 / t.ack_only as f64 },
        })
    );
    Ok(())
}

fn print_guard_event(d: &[u8]) {
    if d.len() < std::mem::size_of::<GuardEvent>() {
        return;
    }
    let e: GuardEvent = unsafe { std::ptr::read_unaligned(d.as_ptr() as *const GuardEvent) };
    let mut v = serde_json::json!({
        "pid": e.pid, "ppid": e.ppid, "uid": e.uid, "cgroup": e.cgroup_id,
        "comm": cstr(&e.comm), "parent_comm": cstr(&e.pcomm), "ts_ns": e.ts_ns,
    });
    match e.kind {
        2 | 3 => {
            v["event"] = (if e.kind == 3 { "connect_denied" } else { "connect" }).into();
            v["dst"] = ip_string(e.family, &e.daddr).into();
            v["dport"] = e.dport.into();
        }
        4 => {
            v["event"] = "exec".into();
            v["file"] = cstr(&e.file).into();
        }
        5 => {
            v["event"] = "tamper".into();
            v["what"] = match e.detail {
                1 => "signal",
                2 => "ptrace",
                3 => "bpf",
                4 => "file_write",
                5 => "unlink_or_rename",
                _ => "unknown",
            }
            .into();
        }
        _ => return,
    }
    println!("{v}");
}

/// Which ring an event came from.
enum Source {
    Xdp,
    Guard,
}

async fn read_ring(
    ring: RingBuf<MapData>,
    src: Source,
    tx: tokio::sync::mpsc::Sender<(Source, Vec<u8>)>,
) -> Result<()> {
    let mut fd = AsyncFd::new(ring)?;
    loop {
        let mut guard = fd.readable_mut().await?;
        let ring = guard.get_inner_mut();
        while let Some(item) = ring.next() {
            let tag = match src {
                Source::Xdp => Source::Xdp,
                Source::Guard => Source::Guard,
            };
            if tx.send((tag, item.to_vec())).await.is_err() {
                return Ok(());
            }
        }
        guard.clear_ready();
    }
}

fn print_stats(bpf: &Ebpf) -> Result<()> {
    let stats: aya::maps::PerCpuArray<_, u64> =
        aya::maps::PerCpuArray::try_from(bpf.map("crmonban_xdp_stats").unwrap())?;
    let mut out = serde_json::Map::new();
    for (i, name) in XDP_REASONS.iter().enumerate() {
        let total: u64 = stats.get(&(i as u32), 0)?.iter().sum();
        out.insert((*name).into(), total.into());
    }
    println!("{}", serde_json::json!({"event": "xdp_stats", "counts": out}));
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    let mut xdp = match &args.iface {
        Some(i) => Some(setup_xdp(&args, i)?),
        None => None,
    };
    let mut lsm = if args.no_lsm { None } else { Some(setup_lsm(&args)?) };

    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Source, Vec<u8>)>(4096);
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(b) = xdp.as_mut() {
        let ring = RingBuf::try_from(b.take_map("crmonban_xdp_events").unwrap())?;
        tasks.spawn(read_ring(ring, Source::Xdp, tx.clone()));
    }
    if let Some(b) = lsm.as_mut() {
        let ring = RingBuf::try_from(b.take_map("crmonban_guard_events").unwrap())?;
        tasks.spawn(read_ring(ring, Source::Guard, tx.clone()));
    }
    drop(tx);
    let mut sketch_tick = tokio::time::interval(std::time::Duration::from_millis(args.interval_ms));

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
    loop {
        tokio::select! {
            _ = sketch_tick.tick() => {
                if let Some(b) = xdp.as_mut() {
                    rotate_sketches(b, args.interval_ms)?;
                }
            }
            Some((src, data)) = rx.recv() => match src {
                Source::Xdp => {
                    if let Some(b) = xdp.as_ref() {
                        print_xdp_event(b, &data);
                    }
                }
                Source::Guard => print_guard_event(&data),
            },
            _ = tick.tick() => {
                if let Some(b) = xdp.as_ref() {
                    print_stats(b)?;
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
            Some(r) = tasks.join_next() => { r??; }
        }
    }
    eprintln!("detaching");
    Ok(())
}
