//! A tiny in-process DNS server on 127.0.0.1, used by the tests and the
//! `--demo` mode to exercise the whole pipeline without the network.

use crate::packet::{build_response, parse, RData, Rcode};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    /// Answers known names, NXDOMAIN for names starting with "dnsbench-".
    Honest,
    /// Answers every name with an address (NXDOMAIN redirection).
    Hijack,
    /// Always SERVFAIL.
    ServFail,
    /// Never answers.
    Silent,
}

#[derive(Debug, Clone, Copy)]
pub struct FakeServer {
    pub behavior: Behavior,
    pub delay: Duration,
    pub ad: bool,
}

/// Bind to 127.0.0.1 on port 0 and serve in a background thread for the life
/// of the process. Returns the bound address.
pub fn spawn(cfg: FakeServer) -> std::io::Result<SocketAddr> {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = sock.local_addr()?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf) {
            let Ok(q) = parse(&buf[..n]) else { continue };
            if cfg.behavior == Behavior::Silent {
                continue;
            }
            let name = q.questions.first().map(|q| q.name.to_ascii_lowercase()).unwrap_or_default();
            let (rcode, answers) = match cfg.behavior {
                Behavior::ServFail => (Rcode::ServFail, vec![]),
                Behavior::Hijack => (Rcode::NoError, vec![RData::A(Ipv4Addr::new(198, 51, 100, 7))]),
                _ if name.starts_with("dnsbench-") => (Rcode::NxDomain, vec![]),
                _ => (Rcode::NoError, vec![RData::A(Ipv4Addr::new(192, 0, 2, 1))]),
            };
            let resp = build_response(&q, rcode, &answers, 60, cfg.ad && rcode == Rcode::NoError);
            if !cfg.delay.is_zero() {
                // Delay in a helper thread so concurrent queries do not queue up.
                let s = sock.try_clone();
                let d = cfg.delay;
                std::thread::spawn(move || {
                    std::thread::sleep(d);
                    if let Ok(s) = s {
                        let _ = s.send_to(&resp, peer);
                    }
                });
            } else {
                let _ = sock.send_to(&resp, peer);
            }
        }
    });
    Ok(addr)
}
