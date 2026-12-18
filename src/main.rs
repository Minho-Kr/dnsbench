use clap::Parser;
use dnsbench::bench::{self, BenchConfig};
use dnsbench::fake::{self, Behavior, FakeServer};
use dnsbench::packet::{TYPE_A, TYPE_AAAA};
use dnsbench::report::{self, Output};
use dnsbench::resolvers::{self, Resolver, Source};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Find the fastest DNS resolver for where you are.
#[derive(Parser, Debug)]
#[command(version, about)]
struct Cli {
    /// Add a resolver: IP, IP:PORT, [IPv6]:PORT or NAME=IP (repeatable)
    #[arg(short, long = "resolver", value_name = "SPEC")]
    resolvers: Vec<String>,
    /// Test only the resolvers given with --resolver
    #[arg(long)]
    only: bool,
    /// Skip the system resolver from /etc/resolv.conf
    #[arg(long)]
    no_system: bool,
    /// Also test secondary addresses of the built-in providers
    #[arg(long)]
    all: bool,
    /// Also test IPv6 built-in resolvers
    #[arg(long)]
    ipv6: bool,
    /// Domain to test (repeatable; replaces the built-in list)
    #[arg(short, long = "domain", value_name = "NAME")]
    domains: Vec<String>,
    /// File with one domain per line (replaces the built-in list)
    #[arg(long, value_name = "FILE")]
    domains_file: Option<String>,
    /// Measurement rounds per domain
    #[arg(short = 'n', long, default_value_t = 3)]
    rounds: u32,
    /// Per-query timeout in milliseconds
    #[arg(short, long, default_value_t = 2000)]
    timeout: u64,
    /// Query AAAA records instead of A
    #[arg(long)]
    aaaa: bool,
    /// Print JSON instead of a table
    #[arg(long)]
    json: bool,
    /// Also write an HTML report with bar charts
    #[arg(long, value_name = "FILE")]
    html: Option<String>,
    /// List the built-in resolvers and exit
    #[arg(long)]
    list: bool,
    /// Offline demo: benchmark built-in fake servers on 127.0.0.1
    #[arg(long)]
    demo: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match real_main(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("dnsbench: {e}");
            ExitCode::from(2)
        }
    }
}

fn demo_resolvers() -> Result<Vec<Resolver>, String> {
    let mk = |name: &str, behavior, ms, ad| -> Result<Resolver, String> {
        let addr = fake::spawn(FakeServer { behavior, delay: Duration::from_millis(ms), ad }).map_err(|e| e.to_string())?;
        Ok(Resolver { name: name.into(), addr, source: Source::User })
    };
    Ok(vec![
        mk("demo-fast", Behavior::Honest, 3, true)?,
        mk("demo-slow", Behavior::Honest, 25, false)?,
        mk("demo-hijacker", Behavior::Hijack, 2, false)?,
        mk("demo-broken", Behavior::ServFail, 1, false)?,
        mk("demo-dead", Behavior::Silent, 0, false)?,
    ])
}

fn real_main(cli: Cli) -> Result<ExitCode, String> {
    if cli.list {
        for (name, ip, primary, note) in resolvers::BUILTIN {
            let flag = if *primary { "" } else { " (secondary, --all)" };
            println!("{name:<20} {ip:<22} {note}{flag}");
        }
        return Ok(ExitCode::SUCCESS);
    }
    let mut list: Vec<Resolver> = Vec::new();
    if cli.demo {
        list = demo_resolvers()?;
    } else {
        if !cli.only {
            if !cli.no_system {
                list.extend(resolvers::system());
            }
            list.extend(resolvers::builtin(cli.all, cli.ipv6));
        }
        for spec in &cli.resolvers {
            list.push(resolvers::parse_spec(spec)?);
        }
    }
    let mut seen = std::collections::HashSet::new();
    list.retain(|r| seen.insert(r.addr));
    if list.is_empty() {
        return Err("no resolvers to test (use --resolver)".into());
    }

    let mut cfg = BenchConfig::default();
    if let Some(f) = &cli.domains_file {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?;
        cfg.domains = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(String::from).collect();
    }
    if !cli.domains.is_empty() {
        cfg.domains = cli.domains.clone();
    }
    if cfg.domains.is_empty() {
        return Err("domain list is empty".into());
    }
    for d in &cfg.domains {
        dnsbench::packet::encode_name(&mut Vec::new(), d).map_err(|e| format!("bad domain {d:?}: {e}"))?;
    }
    cfg.rounds = cli.rounds.max(1);
    cfg.timeout = Duration::from_millis(cli.timeout.max(50));
    cfg.qtype = if cli.aaaa { TYPE_AAAA } else { TYPE_A };

    eprintln!(
        "Testing {} resolvers × {} domains × {} rounds (cached + uncached), plus NXDOMAIN and DNSSEC checks…",
        list.len(),
        cfg.domains.len(),
        cfg.rounds
    );
    let results = bench::run(&list, &cfg);
    let rec = bench::recommend(&results);
    let out = Output {
        tool: "dnsbench",
        version: env!("CARGO_PKG_VERSION"),
        generated_unix: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        domains: &cfg.domains,
        rounds: cfg.rounds,
        timeout_ms: cfg.timeout.as_millis() as u64,
        results: &results,
        recommendation: &rec,
    };
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?);
    } else {
        print!("{}", report::text_table(&results, &rec));
    }
    if let Some(path) = &cli.html {
        std::fs::write(path, report::html(&out)).map_err(|e| format!("{path}: {e}"))?;
        eprintln!("HTML report written to {path}");
    }
    Ok(if results.iter().any(|r| r.score.is_some()) { ExitCode::SUCCESS } else { ExitCode::from(1) })
}
