//! Query engine, statistics, hijack/DNSSEC checks, ranking and recommendation.

use crate::packet::{build_query, parse, Message, Rcode};
use crate::resolvers::{Resolver, Source};
use serde::Serialize;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Prefix of every random name we send, so a server log shows where it came from.
pub const PROBE_PREFIX: &str = "dnsbench-";

/// Small xorshift64* generator for query ids and random labels.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    pub fn from_time(salt: u64) -> Self {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(1);
        Rng::new(n ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn label(&mut self, len: usize) -> String {
        const CH: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        (0..len).map(|_| CH[(self.next_u64() % CH.len() as u64) as usize] as char).collect()
    }
}

#[derive(Debug)]
pub enum QueryError {
    Timeout,
    Io(String),
    Malformed(String),
}

#[derive(Debug)]
pub struct Reply {
    pub ms: f64,
    pub msg: Message,
}

/// Send one query over UDP and wait for the matching reply.
pub fn query(addr: SocketAddr, name: &str, qtype: u16, timeout: Duration, id: u16) -> Result<Reply, QueryError> {
    let io = |e: std::io::Error| QueryError::Io(e.to_string());
    let bind: SocketAddr = if addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let sock = UdpSocket::bind(bind).map_err(io)?;
    sock.connect(addr).map_err(io)?;
    let pkt = build_query(id, name, qtype, true).map_err(|e| QueryError::Malformed(e.to_string()))?;
    let start = Instant::now();
    sock.send(&pkt).map_err(io)?;
    let mut buf = [0u8; 4096];
    loop {
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            return Err(QueryError::Timeout);
        }
        sock.set_read_timeout(Some(timeout - elapsed)).map_err(io)?;
        match sock.recv(&mut buf) {
            Ok(n) => {
                let ms = start.elapsed().as_secs_f64() * 1000.0;
                let ours = n >= 2 && u16::from_be_bytes([buf[0], buf[1]]) == id;
                match parse(&buf[..n]) {
                    Ok(msg) if msg.id == id && msg.is_response() => return Ok(Reply { ms, msg }),
                    Err(e) if ours => return Err(QueryError::Malformed(e.to_string())),
                    _ => continue, // stray packet
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err(QueryError::Timeout)
            }
            Err(e) => return Err(io(e)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Stats {
    pub n: usize,
    pub min: f64,
    pub median: f64,
    pub mean: f64,
    pub p90: f64,
    pub max: f64,
    pub stddev: f64,
}

pub fn summarize(samples: &[f64]) -> Option<Stats> {
    if samples.is_empty() {
        return None;
    }
    let mut s = samples.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let n = s.len();
    let median = if n % 2 == 1 { s[n / 2] } else { (s[n / 2 - 1] + s[n / 2]) / 2.0 };
    let mean = s.iter().sum::<f64>() / n as f64;
    let var = s.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
    let p90_idx = ((0.9 * n as f64).ceil() as usize).clamp(1, n) - 1;
    Some(Stats { n, min: s[0], median, mean, p90: s[p90_idx], max: s[n - 1], stddev: var.sqrt() })
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "verdict", rename_all = "lowercase")]
pub enum Hijack {
    /// Nonexistent names correctly returned NXDOMAIN.
    Clean,
    /// Nonexistent names returned addresses (NXDOMAIN redirection).
    Redirected { addresses: Vec<String> },
    /// Probes got no usable answer.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverReport {
    pub name: String,
    pub address: String,
    pub source: Source,
    pub reachable: bool,
    pub cached: Option<Stats>,
    pub uncached: Option<Stats>,
    pub queries: u32,
    pub answered: u32,
    pub failures: u32,
    pub timeouts: u32,
    pub success_rate: f64,
    pub hijack: Hijack,
    /// Responses with the AD (DNSSEC-validated) bit, out of answered cached queries.
    pub dnssec_ad: u32,
    pub dnssec_seen: u32,
    pub score: Option<f64>,
    pub errors: Vec<String>,
}

impl ResolverReport {
    pub fn validates_dnssec(&self) -> bool {
        self.dnssec_ad > 0
    }
    pub fn hijacked(&self) -> bool {
        matches!(self.hijack, Hijack::Redirected { .. })
    }
}

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub domains: Vec<String>,
    pub rounds: u32,
    pub timeout: Duration,
    pub qtype: u16,
    /// TLDs used for the NXDOMAIN hijack probes.
    pub hijack_tlds: Vec<String>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        BenchConfig {
            domains: DEFAULT_DOMAINS.iter().map(|s| s.to_string()).collect(),
            rounds: 3,
            timeout: Duration::from_millis(2000),
            qtype: crate::packet::TYPE_A,
            hijack_tlds: vec!["com".into(), "net".into()],
        }
    }
}

/// Popular domains; cloudflare.com and ietf.org are DNSSEC-signed, so a
/// validating resolver sets the AD bit for them.
pub const DEFAULT_DOMAINS: &[&str] = &[
    "google.com", "youtube.com", "naver.com", "kakao.com", "wikipedia.org",
    "amazon.com", "github.com", "apple.com", "cloudflare.com", "ietf.org",
];

/// Weighted latency score (lower is better). Uncached lookups weigh more because
/// they are what you feel on a site you have not visited recently. Failures
/// and timeouts inflate the score.
pub fn score(cached_median: f64, uncached_median: Option<f64>, success_rate: f64, timeout_ms: f64) -> f64 {
    let u = uncached_median.unwrap_or(timeout_ms);
    (0.4 * cached_median + 0.6 * u) * (1.0 + 4.0 * (1.0 - success_rate.clamp(0.0, 1.0)))
}

/// Benchmark one resolver.
pub fn bench_resolver(res: &Resolver, cfg: &BenchConfig, seed: u64) -> ResolverReport {
    let mut rng = Rng::from_time(seed);
    let mut rep = ResolverReport {
        name: res.name.clone(),
        address: res.addr.to_string(),
        source: res.source,
        reachable: false,
        cached: None,
        uncached: None,
        queries: 0,
        answered: 0,
        failures: 0,
        timeouts: 0,
        success_rate: 0.0,
        hijack: Hijack::Unknown,
        dnssec_ad: 0,
        dnssec_seen: 0,
        score: None,
        errors: Vec::new(),
    };
    let run = |rep: &mut ResolverReport, rng: &mut Rng, name: &str, count: bool| -> Option<Reply> {
        let id = (rng.next_u64() & 0xffff) as u16;
        let res = query(res.addr, name, cfg.qtype, cfg.timeout, id);
        if count {
            rep.queries += 1;
        }
        let err = match res {
            Ok(r) => {
                rep.reachable = true;
                match r.msg.rcode() {
                    Rcode::NoError | Rcode::NxDomain => {
                        if count {
                            rep.answered += 1;
                        }
                        return Some(r);
                    }
                    rc => {
                        if count {
                            rep.failures += 1;
                        }
                        format!("{rc} for {name}")
                    }
                }
            }
            Err(QueryError::Timeout) => {
                if count {
                    rep.timeouts += 1;
                }
                "timeout".to_string()
            }
            Err(QueryError::Io(e)) | Err(QueryError::Malformed(e)) => {
                if count {
                    rep.failures += 1;
                }
                e
            }
        };
        if rep.errors.len() < 5 && !rep.errors.contains(&err) {
            rep.errors.push(err);
        }
        None
    };

    // Warm-up: fills the resolver cache. Bail out early if it never answers.
    let mut warm_fail = 0;
    for (i, d) in cfg.domains.iter().enumerate() {
        if run(&mut rep, &mut rng, d, false).is_none() {
            warm_fail += 1;
        }
        if i == 2 && warm_fail == 3 && !rep.reachable {
            rep.errors.insert(0, "unreachable (no reply to warm-up queries)".into());
            rep.queries = 0;
            return rep;
        }
    }

    let mut cached = Vec::new();
    let mut uncached = Vec::new();
    for _ in 0..cfg.rounds {
        for d in &cfg.domains {
            if let Some(r) = run(&mut rep, &mut rng, d, true) {
                if r.msg.rcode() == Rcode::NoError {
                    rep.dnssec_seen += 1;
                    if r.msg.authenticated() {
                        rep.dnssec_ad += 1;
                    }
                }
                cached.push(r.ms);
            }
            let rand = format!("{PROBE_PREFIX}{}.{d}", rng.label(10));
            if let Some(r) = run(&mut rep, &mut rng, &rand, true) {
                uncached.push(r.ms);
            }
        }
    }

    // NXDOMAIN redirection probe: random names under real TLDs must not exist.
    let mut verdict = Hijack::Unknown;
    for tld in &cfg.hijack_tlds {
        let name = format!("{PROBE_PREFIX}nx-{}.{tld}", rng.label(16));
        if let Some(r) = run(&mut rep, &mut rng, &name, false) {
            let addrs = r.msg.addresses();
            if r.msg.rcode() == Rcode::NoError && !addrs.is_empty() {
                let mut list: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
                if let Hijack::Redirected { addresses } = &verdict {
                    list.extend(addresses.iter().cloned());
                }
                list.sort();
                list.dedup();
                verdict = Hijack::Redirected { addresses: list };
            } else if verdict == Hijack::Unknown && r.msg.rcode() == Rcode::NxDomain {
                verdict = Hijack::Clean;
            }
        }
    }
    rep.hijack = verdict;

    rep.cached = summarize(&cached);
    rep.uncached = summarize(&uncached);
    rep.success_rate = if rep.queries == 0 { 0.0 } else { rep.answered as f64 / rep.queries as f64 };
    let timeout_ms = cfg.timeout.as_secs_f64() * 1000.0;
    rep.score = rep
        .cached
        .as_ref()
        .map(|c| score(c.median, rep.uncached.as_ref().map(|u| u.median), rep.success_rate, timeout_ms));
    rep
}

/// Benchmark all resolvers in parallel (one thread each) and return them ranked.
pub fn run(resolvers: &[Resolver], cfg: &BenchConfig) -> Vec<ResolverReport> {
    let mut out: Vec<ResolverReport> = std::thread::scope(|s| {
        let handles: Vec<_> = resolvers
            .iter()
            .enumerate()
            .map(|(i, r)| s.spawn(move || bench_resolver(r, cfg, i as u64 + 1)))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    rank(&mut out);
    out
}

/// Order: answered & clean by score, then hijacking resolvers by score, then the rest.
pub fn rank(reports: &mut [ResolverReport]) {
    reports.sort_by(|a, b| {
        let key = |r: &ResolverReport| (r.score.is_none(), r.hijacked());
        key(a)
            .cmp(&key(b))
            .then_with(|| a.score.unwrap_or(f64::MAX).total_cmp(&b.score.unwrap_or(f64::MAX)))
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    None,
}

#[derive(Debug, Clone, Serialize)]
pub struct Recommendation {
    pub name: Option<String>,
    pub address: Option<String>,
    pub confidence: Confidence,
    pub note: String,
}

/// Pick the best trustworthy resolver from a ranked list and say how sure we are.
pub fn recommend(ranked: &[ResolverReport]) -> Recommendation {
    let good: Vec<&ResolverReport> =
        ranked.iter().filter(|r| r.score.is_some() && !r.hijacked() && r.success_rate >= 0.9).collect();
    let Some(best) = good.first() else {
        return Recommendation {
            name: None,
            address: None,
            confidence: Confidence::None,
            note: "No resolver answered reliably without NXDOMAIN redirection. Check your network or firewall (UDP port 53).".into(),
        };
    };
    let samples = best.cached.as_ref().map_or(0, |s| s.n) + best.uncached.as_ref().map_or(0, |s| s.n);
    let bs = best.score.unwrap_or(0.0).max(0.001);
    let (confidence, mut note) = match good.get(1) {
        None => (Confidence::Medium, format!("{} is the only resolver that answered reliably.", best.name)),
        Some(second) => {
            let gap = (second.score.unwrap_or(bs) - bs) / bs;
            let pct = (gap * 100.0).round();
            if gap >= 0.25 && samples >= 20 {
                (Confidence::High, format!("{} is clearly fastest, {pct}% ahead of {}.", best.name, second.name))
            } else if gap >= 0.10 {
                (
                    Confidence::Medium,
                    format!("{} is {pct}% ahead of {}; re-run at another time of day to confirm.", best.name, second.name),
                )
            } else {
                (
                    Confidence::Low,
                    format!(
                        "{} and {} are within {pct}% of each other, which is inside normal noise; either is fine, so choose by privacy or filtering features.",
                        best.name, second.name
                    ),
                )
            }
        }
    };
    if samples < 20 {
        note.push_str(" Few samples; use --rounds 5 for a firmer result.");
    }
    if best.source == Source::System {
        note.push_str(" Your current system resolver is already the best choice.");
    }
    Recommendation { name: Some(best.name.clone()), address: Some(best.address.clone()), confidence, note }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rep(name: &str, score: Option<f64>, hijack: Hijack, n: usize) -> ResolverReport {
        let st = summarize(&vec![10.0; n]);
        ResolverReport {
            name: name.into(),
            address: "192.0.2.1:53".into(),
            source: Source::Builtin,
            reachable: score.is_some(),
            cached: if score.is_some() { st.clone() } else { None },
            uncached: if score.is_some() { st } else { None },
            queries: 10,
            answered: if score.is_some() { 10 } else { 0 },
            failures: 0,
            timeouts: 0,
            success_rate: if score.is_some() { 1.0 } else { 0.0 },
            hijack,
            dnssec_ad: 0,
            dnssec_seen: 0,
            score,
            errors: vec![],
        }
    }

    #[test]
    fn stats_basic() {
        let s = summarize(&[5.0, 1.0, 3.0, 2.0, 4.0, 10.0, 6.0, 7.0, 8.0, 9.0]).unwrap();
        assert_eq!((s.n, s.min, s.max), (10, 1.0, 10.0));
        assert_eq!(s.median, 5.5);
        assert_eq!(s.mean, 5.5);
        assert_eq!(s.p90, 9.0);
        assert!((s.stddev - 2.8723).abs() < 1e-3);
        assert_eq!(summarize(&[7.0]).unwrap().p90, 7.0);
        assert!(summarize(&[]).is_none());
    }

    #[test]
    fn score_penalizes_failures() {
        let ok = score(10.0, Some(20.0), 1.0, 2000.0);
        assert!((ok - 16.0).abs() < 1e-9);
        assert!(score(10.0, Some(20.0), 0.5, 2000.0) > ok * 2.0);
        assert!(score(10.0, None, 1.0, 2000.0) > 1000.0);
    }

    #[test]
    fn ranking_puts_hijackers_and_dead_last() {
        let mut v = vec![
            rep("dead", None, Hijack::Unknown, 0),
            rep("fast-hijack", Some(1.0), Hijack::Redirected { addresses: vec!["1.2.3.4".into()] }, 20),
            rep("slow", Some(30.0), Hijack::Clean, 20),
            rep("fast", Some(5.0), Hijack::Clean, 20),
        ];
        rank(&mut v);
        let names: Vec<_> = v.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["fast", "slow", "fast-hijack", "dead"]);
        let rec = recommend(&v);
        assert_eq!(rec.name.as_deref(), Some("fast"));
        assert_eq!(rec.confidence, Confidence::High);
    }

    #[test]
    fn confidence_levels() {
        let mut v = vec![rep("a", Some(10.0), Hijack::Clean, 20), rep("b", Some(10.5), Hijack::Clean, 20)];
        assert_eq!(recommend(&v).confidence, Confidence::Low);
        v[1].score = Some(11.5);
        assert_eq!(recommend(&v).confidence, Confidence::Medium);
        let few = vec![rep("a", Some(10.0), Hijack::Clean, 3), rep("b", Some(20.0), Hijack::Clean, 3)];
        let r = recommend(&few);
        assert_eq!(r.confidence, Confidence::Medium);
        assert!(r.note.contains("--rounds"));
        assert_eq!(recommend(&[rep("x", None, Hijack::Unknown, 0)]).confidence, Confidence::None);
    }

    #[test]
    fn rng_labels() {
        let mut r = Rng::new(42);
        let a = r.label(12);
        let b = r.label(12);
        assert_eq!(a.len(), 12);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));
    }
}
