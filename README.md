[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# dnsbench — Find the fastest DNS resolver for where you are

Every page load starts with a DNS lookup, and the "fastest DNS" lists on the web were measured from someone else's network. dnsbench measures from **yours**: it queries well-known public resolvers and your current system resolver with real popular domains, separates cached from uncached lookups, ranks them, and tells you how confident the recommendation is. It also catches resolvers that quietly redirect typos to ad pages and shows which ones validate DNSSEC. A single small binary with its own DNS implementation — no `dig`, no runtime.

## Killer features

- **Ranking with an honest recommendation.** Resolvers are scored on median cached and uncached latency, with failures and timeouts penalised. The recommendation comes with a confidence level (high / medium / low) that says when the top two are within noise, so you don't switch providers over 0.3 ms. `--json` gives the full numbers for scripts.
- **NXDOMAIN hijack check and DNSSEC reporting.** A random name that cannot exist must return NXDOMAIN; resolvers that answer it with an address are flagged `REDIRECT` and never recommended. The AD bit is recorded on every answer, so you can see which resolvers validate DNSSEC (for signed domains such as cloudflare.com and ietf.org).
- **HTML report with bar charts.** `--html report.html` writes a single self-contained page (no JavaScript, no external files) with the ranking table and cached / uncached latency bar charts — easy to attach to a ticket or send to a customer.

## Features

- Own DNS wire-format code over UDP: A/AAAA queries with EDNS0, name compression, all standard RCODEs, query-id matching.
- Built-in list: Cloudflare, Google, Quad9, OpenDNS, AdGuard and the Korean ISP resolvers of KT, SK Broadband and LG U+ (`--all` adds secondary addresses, `--ipv6` adds IPv6 resolvers, `--list` shows them).
- The system resolver is read from `/etc/resolv.conf` (Linux/macOS). On Windows, add your current DNS server with `--resolver`.
- Your own resolvers: `--resolver 192.168.0.1`, `--resolver Office=10.0.0.2`, `--resolver 127.0.0.1:5353`, `--only` to test just those.
- Cached latency = repeat lookups of popular names after a warm-up; uncached latency = random subdomains (`dnsbench-xxxx.<domain>`) that force a fresh recursive lookup.
- Statistics per resolver: min, median, mean, p90, max, stddev, success rate, timeouts, failures (SERVFAIL, REFUSED, …).
- Unreachable resolvers are detected after three warm-up queries, so a dead address doesn't stall the run. All resolvers are tested in parallel.
- Custom domain lists (`--domain`, `--domains-file`), rounds, timeout, AAAA mode.
- `--demo` runs the whole pipeline against fake servers on 127.0.0.1, without the network.
- Exit code 0 when at least one resolver answered, 1 when none did, 2 on usage errors.

## Install

```sh
cargo build --release
# binary: target/release/dnsbench  (target/release/dnsbench.exe on Windows)
```

## Usage

```sh
dnsbench                                   # built-in list + system resolver
dnsbench --rounds 5 --html report.html     # more samples, HTML report
dnsbench --only -r 1.1.1.1 -r Router=192.168.0.1 -d naver.com -d kakao.com
dnsbench --json > result.json
dnsbench --list
dnsbench --demo                            # offline demo with local fake servers
```

Sample output (`dnsbench --demo -n 2`; the fake servers have fixed delays):

```text
 #  Resolver             Address                    Cached   Uncached   Unc. p90   OK%  T/O  NXDOMAIN   DNSSEC
 1  demo-fast            127.0.0.1:40589            3.2 ms     3.2 ms     3.2 ms   100    0  ok         AD 20/20
 2  demo-slow            127.0.0.1:33711           25.3 ms    25.3 ms    25.4 ms   100    0  ok         no AD
 3  demo-hijacker        127.0.0.1:53455            2.2 ms     2.2 ms     2.2 ms   100    0  REDIRECT   no AD
 -  demo-broken          127.0.0.1:55189                 -          -          -     0    0  ?          -
 -  demo-dead            127.0.0.1:52081        unreachable (no reply to warm-up queries)

Recommendation: demo-fast (127.0.0.1:40589) — confidence: High
  demo-fast is clearly fastest, 698% ahead of demo-slow.
Warning: demo-hijacker answered a nonexistent name with 198.51.100.7 (NXDOMAIN redirection). Typos may lead to ad or tracking pages.
Note: demo-broken replied but never with an answer: SERVFAIL for google.com
```

Columns: **Cached** / **Uncached** are medians, **Unc. p90** is the 90th percentile of uncached lookups, **OK%** is the share of queries answered with NOERROR or NXDOMAIN, **T/O** is timeouts, **NXDOMAIN** is the hijack check, **DNSSEC** counts answers with the AD bit set.

Notes: ISP resolvers often answer only their own subscribers, so from another network they show up as unreachable — that is expected. Results depend on time of day; run it a few times before changing your router settings.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any contribution you submit for inclusion in this project, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
