//! Adversarial fuzz of the packet path's parsers, each via the SAME entry the
//! engine uses: `ProtocolDetector::analyze` (sections 1-4), the raw-bytes
//! packet parsers `parse_ethernet_packet`/`parse_ip_packet`/layer234
//! `parse_packet` (section 5), `DpiEngine::process_packet` (section 6) and the
//! signature matcher's content/byte_test/byte_jump/isdataat evaluation
//! (section 7). Feeds empty/short/truncated/structured/random inputs and
//! asserts NOTHING panics; exits non-zero otherwise. This guards the class of
//! bug that crash-looped crmonban in production (a malformed SSH packet ->
//! `payload[6..5]` slice panic), now also fenced by the packet-path lint wall
//! (audit fix 18).

use std::net::{IpAddr, Ipv4Addr};
use std::panic::{self, AssertUnwindSafe};

use crmonban::protocols::{ProtocolConfig, ProtocolDetector};
use crmonban::types::{Flow, IpProtocol, Packet};

fn v4() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
}

fn mk(proto: IpProtocol, sport: u16, dport: u16, payload: &[u8]) -> Packet {
    let mut p = Packet::new(1, v4(), v4(), proto, "fuzz");
    match proto {
        IpProtocol::Tcp => {
            if let Some(t) = p.tcp_mut() {
                t.src_port = sport;
                t.dst_port = dport;
                t.payload = payload.to_vec();
            }
        }
        IpProtocol::Udp => {
            if let Some(u) = p.udp_mut() {
                u.src_port = sport;
                u.dst_port = dport;
                u.payload = payload.to_vec();
            }
        }
        _ => {}
    }
    p.raw_len = 40 + payload.len() as u32;
    p
}

fn fuzz_one(
    det: &ProtocolDetector,
    proto: IpProtocol,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Option<String> {
    let pkt = mk(proto, sport, dport, payload);
    let mut flow = Flow::new(1, &pkt);
    let r = panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = det.analyze(&pkt, &mut flow);
    }));
    match r {
        Ok(_) => None,
        Err(e) => {
            let msg = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            let head: Vec<u8> = payload.iter().take(24).copied().collect();
            Some(format!(
                "PANIC proto={:?} sport={} dport={} len={} head={:02x?} :: {}",
                proto,
                sport,
                dport,
                payload.len(),
                head,
                msg
            ))
        }
    }
}

fn record(o: Option<String>, total: &mut u64, panics: &mut u64, first: &mut Vec<String>) {
    *total += 1;
    if let Some(m) = o {
        *panics += 1;
        if first.len() < 40 {
            first.push(m);
        }
    }
}

// deterministic xorshift64 — no external rand dep, reproducible
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next() as usize) % n.max(1)
    }
}

fn main() {
    // Silence the default panic printer; we report from catch_unwind ourselves.
    panic::set_hook(Box::new(|_| {}));

    let det = ProtocolDetector::new(ProtocolConfig::default());
    let tcp_ports: [u16; 22] = [
        22, 80, 443, 53, 25, 21, 110, 143, 445, 2049, 135, 88, 3389, 5060, 1883, 502, 20000, 5900,
        587, 993, 8080, 4444,
    ];
    let udp_ports: [u16; 11] = [53, 67, 68, 161, 123, 69, 500, 1883, 5060, 502, 4500];

    let mut total = 0u64;
    let mut panics = 0u64;
    let mut first: Vec<String> = Vec::new();

    // 1. systematic short payloads (every length 0..=48, several byte patterns)
    for len in 0..=48usize {
        let pats: [Vec<u8>; 5] = [
            vec![0u8; len],
            vec![0xffu8; len],
            (0..len).map(|i| i as u8).collect(),
            (0..len).map(|i| 0xffu8.wrapping_sub(i as u8)).collect(),
            vec![0x20u8; len],
        ];
        for p in &pats {
            for &dp in &tcp_ports {
                record(fuzz_one(&det, IpProtocol::Tcp, 40000, dp, p), &mut total, &mut panics, &mut first);
                record(fuzz_one(&det, IpProtocol::Tcp, dp, 40000, p), &mut total, &mut panics, &mut first);
            }
            for &dp in &udp_ports {
                record(fuzz_one(&det, IpProtocol::Udp, 40000, dp, p), &mut total, &mut panics, &mut first);
            }
        }
    }

    // 2. protocol-magic prefixes truncated at every offset
    let magics: [&[u8]; 10] = [
        &b"SSH-2.0-OpenSSH_9.0\r\n"[..],
        &b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n"[..],
        &[0x16, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0xfc, 0x03][..], // TLS ClientHello-ish
        &b"220 service ready\r\n"[..],
        &b"EHLO host\r\nAUTH LOGIN\r\n"[..],
        &b"USER root\r\nPASS x\r\n"[..],
        &[0, 0, 0, 2, 1, 5][..], // SSH binary: packet_len=2, pad=1 -> payload_len=0 (the prod crash shape)
        &[0xff, 0xff, 0xff, 0xff, 0xff][..],
        &[0x00, 0x01, 0x00, 0x00, 0x00, 0x01][..], // DNS-ish
        &[0x80, 0x00, 0x00, 0x00][..],
    ];
    for m in magics {
        for cut in 0..=m.len() {
            let p = &m[..cut];
            for &dp in &tcp_ports {
                record(fuzz_one(&det, IpProtocol::Tcp, 40000, dp, p), &mut total, &mut panics, &mut first);
            }
            for &dp in &udp_ports {
                record(fuzz_one(&det, IpProtocol::Udp, 40000, dp, p), &mut total, &mut panics, &mut first);
            }
        }
    }

    // 3. SSH-binary lying-length sweep (the exact prod-crash family)
    for plen in 0u8..=8 {
        for pad in 0u8..=8 {
            let mut p = vec![0u8, 0, 0, plen, pad];
            p.extend_from_slice(&[5u8, 1, 2, 3]);
            record(fuzz_one(&det, IpProtocol::Tcp, 40000, 22, &p), &mut total, &mut panics, &mut first);
        }
    }

    // 4. random fuzz — many iterations, random length/bytes/port/proto
    let mut rng = Rng(0x9E3779B97F4A7C15);
    for _ in 0..400_000u64 {
        let len = rng.range(400);
        let mut p = vec![0u8; len];
        for b in p.iter_mut() {
            *b = rng.byte();
        }
        if rng.next() & 1 == 0 {
            let dp = tcp_ports[rng.range(tcp_ports.len())];
            record(fuzz_one(&det, IpProtocol::Tcp, 40000, dp, &p), &mut total, &mut panics, &mut first);
        } else {
            let dp = udp_ports[rng.range(udp_ports.len())];
            record(fuzz_one(&det, IpProtocol::Udp, 40000, dp, &p), &mut total, &mut panics, &mut first);
        }
    }

    // 5. raw-bytes packet parsers: the first code that touches wire bytes.
    //    Structured base frames truncated at every offset and bit-flipped, plus
    //    pure random bytes.
    {
        let mut catch = |name: &str, data: &[u8], f: &dyn Fn(&[u8])| {
            let r = panic::catch_unwind(AssertUnwindSafe(|| f(data)));
            record(
                r.err().map(|_| {
                    let head: Vec<u8> = data.iter().take(24).copied().collect();
                    format!("{} panicked on {:02x?} (len {})", name, head, data.len())
                }),
                &mut total,
                &mut panics,
                &mut first,
            );
        };
        let eth: &dyn Fn(&[u8]) = &|d| {
            let _ = crmonban::core::parse_ethernet_packet(d, 1, "fuzz".to_string());
        };
        let ip: &dyn Fn(&[u8]) = &|d| {
            let _ = crmonban::core::parse_ip_packet(d, 1, "fuzz".to_string());
        };
        let l234: &dyn Fn(&[u8]) = &|d| {
            let _ = crmonban::layer234::parser::parse_packet(d, 0);
        };

        // Structured base: a real Ethernet+IPv4+TCP frame with payload.
        let base = {
            let builder = etherparse::PacketBuilder::ethernet2([2; 6], [4; 6])
                .ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
                .tcp(40000, 80, 1, 64240);
            let payload = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
            let mut pkt = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut pkt, payload).expect("build base frame");
            pkt
        };
        for cut in 0..=base.len() {
            let d = &base[..cut];
            catch("parse_ethernet_packet", d, eth);
            catch("layer234 parse_packet", d, l234);
            if cut >= 14 {
                catch("parse_ip_packet", &d[14..], ip);
            }
        }
        let mut rng = Rng(0xD1CEB00C0FFEE);
        // Bit-flipped structured frames
        for _ in 0..30_000u64 {
            let mut d = base.clone();
            for _ in 0..=rng.range(6) {
                let i = rng.range(d.len());
                d[i] ^= rng.byte().max(1);
            }
            catch("parse_ethernet_packet", &d, eth);
            catch("layer234 parse_packet", &d, l234);
            catch("parse_ip_packet", &d[14..], ip);
        }
        // Pure random bytes
        for _ in 0..60_000u64 {
            let len = rng.range(120);
            let mut d = vec![0u8; len];
            for b in d.iter_mut() {
                *b = rng.byte();
            }
            catch("parse_ethernet_packet", &d, eth);
            catch("parse_ip_packet", &d, ip);
            catch("layer234 parse_packet", &d, l234);
        }
    }

    // 6. DPI engine on raw IP packets: regexes + its own conn tracking and
    //    TLS ClientHello walker, every detector on.
    {
        let config = crmonban::config::DpiConfig {
            enabled: true,
            detect_sqli: true,
            detect_xss: true,
            detect_cmdi: true,
            detect_path_traversal: true,
            detect_protocol_anomaly: true,
            detect_shellcode: true,
            action: "log".to_string(),
            ..Default::default()
        };
        let mut engine = crmonban::dpi::DpiEngine::new(config).expect("dpi engine");
        let base = {
            let builder = etherparse::PacketBuilder::ipv4([10, 0, 0, 1], [10, 0, 0, 2], 64)
                .tcp(40000, 80, 1, 64240);
            let payload = b"\x16\x03\x01\x00\x20\x01GET /?q=$(id) HTTP/1.1\r\n\r\n";
            let mut pkt = Vec::with_capacity(builder.size(payload.len()));
            builder.write(&mut pkt, payload).expect("build base ip packet");
            pkt
        };
        let mut rng = Rng(0xFEEDFACE5EED);
        let mut catch = |data: &[u8], engine: &mut crmonban::dpi::DpiEngine| {
            let r = panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = engine.process_packet(data);
            }));
            record(
                r.err().map(|_| {
                    let head: Vec<u8> = data.iter().take(24).copied().collect();
                    format!("DpiEngine panicked on {:02x?} (len {})", head, data.len())
                }),
                &mut total,
                &mut panics,
                &mut first,
            );
        };
        for cut in 0..=base.len() {
            catch(&base[..cut], &mut engine);
        }
        for _ in 0..40_000u64 {
            let mut d = base.clone();
            for _ in 0..=rng.range(6) {
                let i = rng.range(d.len());
                d[i] ^= rng.byte().max(1);
            }
            catch(&d, &mut engine);
        }
        for _ in 0..40_000u64 {
            let len = rng.range(200);
            let mut d = vec![0u8; len];
            for b in d.iter_mut() {
                *b = rng.byte();
            }
            catch(&d, &mut engine);
        }
    }

    // 7. Signature matcher: content modifiers and the byte_test/byte_jump/
    //    isdataat evaluators over adversarial payloads.
    {
        use crmonban::signatures::{FlowState, ProtocolContext, SignatureEngine};
        let mut engine = SignatureEngine::new(crmonban::signatures::SignatureConfig::default());
        let rules = [
            r#"alert tcp any any -> any any (msg:"bt"; dsize:>3; byte_test:4,>,399,0; sid:9101; rev:1;)"#,
            r#"alert tcp any any -> any any (msg:"btrel"; content:"LEN:"; byte_test:2,>,10,0,relative; sid:9102; rev:1;)"#,
            r#"alert tcp any any -> any any (msg:"bj"; content:"HDR"; byte_jump:2,0,relative; content:"TAG"; within:8; sid:9103; rev:1;)"#,
            r#"alert tcp any any -> any any (msg:"ida"; content:"END"; isdataat:!2,relative; sid:9104; rev:1;)"#,
            r#"alert tcp any any -> any any (msg:"off"; content:"MID"; offset:4; depth:12; sid:9105; rev:1;)"#,
            r#"alert tcp any any -> any any (msg:"dist"; content:"AA"; content:"BB"; distance:1; within:6; nocase; sid:9106; rev:1;)"#,
        ];
        for r in rules {
            engine.add_rule(crmonban::signatures::parser::parse_rule(r).expect("fuzz rule parses"));
        }
        let flow_state = FlowState { established: true, to_server: true };
        let mut rng = Rng(0xBADC0DECAFE);
        for i in 0..60_000u64 {
            let len = rng.range(160);
            let mut p = vec![0u8; len];
            for b in p.iter_mut() {
                *b = rng.byte();
            }
            // Half the cases: seed the anchors so the relative evaluators run.
            if i % 2 == 0 && p.len() > 8 {
                let anchors: [&[u8]; 4] = [b"LEN:", b"HDR", b"END", b"MID"];
                let a = anchors[rng.range(anchors.len())];
                let at = rng.range(p.len() - a.len().min(p.len()) + 1);
                let n = a.len().min(p.len() - at);
                p[at..at + n].copy_from_slice(&a[..n]);
            }
            let pkt = mk(IpProtocol::Tcp, 40000, 80, &p);
            let r = panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = engine.match_packet(&pkt, &ProtocolContext::None, &flow_state);
            }));
            record(
                r.err().map(|_| {
                    let head: Vec<u8> = p.iter().take(24).copied().collect();
                    format!("SignatureEngine panicked on {:02x?} (len {})", head, p.len())
                }),
                &mut total,
                &mut panics,
                &mut first,
            );
        }
    }

    let _ = panic::take_hook();
    println!("proto_fuzz: {} cases fuzzed, {} panics", total, panics);
    for m in &first {
        eprintln!("{}", m);
    }
    if panics > 0 {
        std::process::exit(1);
    }
    println!("OK — no parser panicked");
}
