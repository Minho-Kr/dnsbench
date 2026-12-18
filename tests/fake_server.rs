use dnsbench::bench::{self, BenchConfig, Confidence, Hijack};
use dnsbench::fake::{spawn, Behavior, FakeServer};
use dnsbench::packet::{Rcode, TYPE_A};
use dnsbench::report;
use dnsbench::resolvers::{Resolver, Source};
use std::time::Duration;

fn server(name: &str, behavior: Behavior, ms: u64, ad: bool) -> Resolver {
    let addr = spawn(FakeServer { behavior, delay: Duration::from_millis(ms), ad }).unwrap();
    Resolver { name: name.into(), addr, source: Source::User }
}

fn cfg() -> BenchConfig {
    BenchConfig {
        domains: vec!["example.com".into(), "example.org".into(), "example.net".into()],
        rounds: 3,
        timeout: Duration::from_millis(400),
        qtype: TYPE_A,
        hijack_tlds: vec!["com".into(), "net".into()],
    }
}

#[test]
fn single_query_against_fake_server() {
    let r = server("honest", Behavior::Honest, 0, true);
    let ok = bench::query(r.addr, "example.com", TYPE_A, Duration::from_millis(500), 4242).unwrap();
    assert_eq!(ok.msg.rcode(), Rcode::NoError);
    assert!(ok.msg.authenticated());
    assert_eq!(ok.msg.addresses()[0].to_string(), "192.0.2.1");
    let nx = bench::query(r.addr, "dnsbench-zzz.example.com", TYPE_A, Duration::from_millis(500), 7).unwrap();
    assert_eq!(nx.msg.rcode(), Rcode::NxDomain);
    let silent = server("silent", Behavior::Silent, 0, false);
    assert!(matches!(
        bench::query(silent.addr, "example.com", TYPE_A, Duration::from_millis(150), 1),
        Err(bench::QueryError::Timeout)
    ));
}

#[test]
fn full_benchmark_ranks_and_detects_hijack() {
    let list = vec![
        server("slow", Behavior::Honest, 40, false),
        server("fast", Behavior::Honest, 2, true),
        server("hijacker", Behavior::Hijack, 0, false),
        server("servfail", Behavior::ServFail, 0, false),
        server("dead", Behavior::Silent, 0, false),
    ];
    let c = cfg();
    let res = bench::run(&list, &c);
    let names: Vec<&str> = res.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(&names[..3], ["fast", "slow", "hijacker"], "{names:?}");

    let fast = &res[0];
    assert_eq!(fast.hijack, Hijack::Clean);
    assert_eq!(fast.queries, 18);
    assert_eq!(fast.success_rate, 1.0);
    assert!(fast.validates_dnssec());
    assert_eq!(fast.dnssec_ad, 9);
    assert!(fast.uncached.as_ref().unwrap().median >= 2.0);

    let slow = &res[1];
    assert!(!slow.validates_dnssec());
    assert!(slow.cached.as_ref().unwrap().median >= 40.0);

    let hj = res.iter().find(|r| r.name == "hijacker").unwrap();
    assert_eq!(hj.hijack, Hijack::Redirected { addresses: vec!["198.51.100.7".into()] });

    let sf = res.iter().find(|r| r.name == "servfail").unwrap();
    assert!(sf.reachable && sf.score.is_none());
    assert_eq!(sf.failures, 18);

    let dead = res.iter().find(|r| r.name == "dead").unwrap();
    assert!(!dead.reachable);
    assert!(dead.errors[0].contains("unreachable"));

    let rec = bench::recommend(&res);
    assert_eq!(rec.name.as_deref(), Some("fast"));
    assert_eq!(rec.confidence, Confidence::Medium); // 18 samples < 20 → never "high"

    let table = report::text_table(&res, &rec);
    let html = report::html(&report::Output {
        tool: "dnsbench",
        version: "test",
        generated_unix: 0,
        domains: &c.domains,
        rounds: c.rounds,
        timeout_ms: 400,
        results: &res,
        recommendation: &rec,
    });
    assert!(table.contains("Warning: hijacker answered a nonexistent name with 198.51.100.7"));
    assert!(table.contains("Note: servfail replied but never with an answer: SERVFAIL"));
    assert!(html.contains("REDIRECT → 198.51.100.7"));
    let out = report::Output {
        tool: "dnsbench",
        version: "test",
        generated_unix: 0,
        domains: &c.domains,
        rounds: c.rounds,
        timeout_ms: 400,
        results: &res,
        recommendation: &rec,
    };
    assert!(html.contains("<svg") && html.contains("#2e9d5b") && html.contains("#d9534f"));
    let json = serde_json::to_value(&out).unwrap();
    assert_eq!(json["recommendation"]["name"], "fast");
    assert_eq!(json["results"][2]["hijack"]["verdict"], "redirected");
}
