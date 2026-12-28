//! Native Rust implementation of the LabLink UDP network probe.
//!
//! Replaces `py/netprobe.py` with zero Python dependency and zero external
//! crates: binds unicast (`port`) and multicast (`239.255.0.1:port+1`) UDP
//! sockets, sends from an ephemeral port (matching DDS asymmetric-port
//! behavior so stateful firewalls are not fooled), and probes unicast,
//! multicast, and 16 kB fragmented datagrams in the ROS domain's port range.

use crate::probe::NetSide;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MULTICAST_GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 0, 1);
const BIG_PER_ROUND: u32 = 4;
const BIG_PAYLOAD_BYTES: usize = 16_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetProbeConfig {
    pub me: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub port: u16,
    pub tx_nonce: String,
    pub rx_nonce: String,
    pub duration: f64,
}

/// Run one side of the UDP network probe natively in Rust.
pub fn run_native(cfg: &NetProbeConfig) -> NetSide {
    let mut side = NetSide {
        large_each: BIG_PER_ROUND,
        ..Default::default()
    };

    let u = match UdpSocket::bind(SocketAddrV4::new(cfg.me, cfg.port)) {
        Ok(s) => s,
        Err(e) => {
            side.error = Some(format!("unicast bind failed: {e}"));
            return side;
        }
    };
    let _ = u.set_nonblocking(true);

    let m = match bind_multicast(cfg.me, cfg.port.saturating_add(1)) {
        Ok(s) => Some(s),
        Err(e) => {
            // Multicast join failure is non-fatal (e.g., Tailscale/WSL2 NAT).
            side.send_error.get_or_insert(format!("multicast: {e}"));
            None
        }
    };

    let o = match UdpSocket::bind(SocketAddrV4::new(cfg.me, 0)) {
        Ok(s) => s,
        Err(e) => {
            side.error = Some(format!("sender bind failed: {e}"));
            return side;
        }
    };
    // macOS refuses datagrams larger than the send buffer, 9 kB by default.
    let room: libc::c_int = 1 << 20;
    // SAFETY: a valid socket and an int that outlives the call.
    unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&o),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&room as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let _ = o.set_multicast_ttl_v4(1);
    let _ = o.set_multicast_loop_v4(false);

    // Run ping concurrently as a supplementary reachability signal.
    let ping_child = Command::new("ping")
        .args([
            "-n",
            "-c",
            "3",
            "-i",
            "0.4",
            "-W",
            // Milliseconds on macOS, where -I is for multicast only.
            if cfg!(target_os = "macos") {
                "1000"
            } else {
                "1"
            },
            if cfg!(target_os = "macos") {
                "-S"
            } else {
                "-I"
            },
            &cfg.me.to_string(),
            &cfg.peer.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok();

    let pkt_u = format!("LLN u {}", cfg.tx_nonce).into_bytes();
    let pkt_m = format!("LLN m {}", cfg.tx_nonce).into_bytes();
    let mut pkt_l = format!("LLN l {}", cfg.tx_nonce).into_bytes();
    pkt_l.resize(pkt_l.len() + BIG_PAYLOAD_BYTES, b' ');

    let peer_u = SocketAddrV4::new(cfg.peer, cfg.port);
    let mcast_dst = SocketAddrV4::new(MULTICAST_GROUP, cfg.port.saturating_add(1));

    let t0 = Instant::now();
    let dur = Duration::from_secs_f64(cfg.duration.clamp(0.1, 30.0));
    let mut next_tx = Instant::now();
    let mut ok_at: Option<Instant> = None;
    let mut buf = [0u8; 65_535];

    while t0.elapsed() < dur {
        let now = Instant::now();
        if ok_at.is_none()
            && side.unicast_rx >= 1
            && side.multicast_rx >= 1
            && side.large_rx >= BIG_PER_ROUND
        {
            ok_at = Some(now);
        }
        if let Some(at) = ok_at {
            if at.elapsed() >= Duration::from_millis(350) {
                break;
            }
        }

        let remaining = dur.saturating_sub(t0.elapsed());
        if now >= next_tx && remaining > Duration::from_millis(500) {
            next_tx = now + Duration::from_millis(150);
            for (pkt, dst) in [(&pkt_u, peer_u), (&pkt_m, mcast_dst)] {
                match o.send_to(pkt, dst) {
                    Ok(_) => side.sent += 1,
                    Err(e) => side.send_error = Some(e.to_string()),
                }
            }
            for _ in 0..BIG_PER_ROUND {
                match o.send_to(&pkt_l, peer_u) {
                    Ok(_) => side.sent += 1,
                    Err(e) => side.send_error = Some(e.to_string()),
                }
            }
        }

        let mut got_any = false;
        for sock in std::iter::once(&u).chain(m.iter()) {
            loop {
                match sock.recv(&mut buf) {
                    Ok(n) => {
                        got_any = true;
                        parse_packet(&buf[..n], &cfg.rx_nonce, &mut side);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        if !got_any {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    if let Some(child) = ping_child {
        if let Ok(out) = child.wait_with_output() {
            let s = String::from_utf8_lossy(&out.stdout);
            for part in s.split(',') {
                if part.contains(" received") {
                    if let Some(n) = part
                        .split_whitespace()
                        .next()
                        .and_then(|w| w.parse::<u32>().ok())
                    {
                        side.ping = Some(n > 0);
                    }
                }
            }
        }
    }

    side
}

fn bind_multicast(me: Ipv4Addr, port: u16) -> std::io::Result<UdpSocket> {
    use std::os::unix::io::FromRawFd;
    // Set SO_REUSEADDR before bind so concurrent multicast listeners on the
    // same host/port do not collide (matching py/netprobe.py).
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let yes: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&yes as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = port.to_be();
    addr.sin_addr = libc::in_addr { s_addr: 0 }; // INADDR_ANY
    let rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    sock.join_multicast_v4(&MULTICAST_GROUP, &me)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn parse_packet(data: &[u8], expected_rx: &str, side: &mut NetSide) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut parts = text.split_whitespace();
    if parts.next() != Some("LLN") {
        return;
    }
    let kind = parts.next();
    let nonce = parts.next();
    if nonce != Some(expected_rx) || parts.next().is_some() {
        return;
    }
    match kind {
        Some("u") => side.unicast_rx += 1,
        Some("m") => side.multicast_rx += 1,
        Some("l") => side.large_rx += 1,
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_netprobe_round_trip_on_loopback() {
        let cfg = NetProbeConfig {
            me: Ipv4Addr::LOCALHOST,
            peer: Ipv4Addr::LOCALHOST,
            // Several test runs may share this computer.
            port: 40_000 + (std::process::id() % 9_000) as u16,
            tx_nonce: "abc123".into(),
            rx_nonce: "abc123".into(),
            duration: 2.0,
        };
        let t0 = Instant::now();
        let res = run_native(&cfg);
        assert!(res.error.is_none(), "unexpected error: {:?}", res.error);
        assert!(
            res.unicast_rx >= 1,
            "expected unicast_rx >= 1, got {}",
            res.unicast_rx
        );
        assert!(
            res.large_rx >= 1,
            "expected large_rx >= 1, got {}",
            res.large_rx
        );
        assert!(t0.elapsed() < Duration::from_secs(3));
    }
}
