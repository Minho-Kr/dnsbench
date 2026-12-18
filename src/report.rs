//! Text table, JSON and HTML output.

use crate::bench::{Hijack, Recommendation, ResolverReport};
use serde::Serialize;

#[derive(Serialize)]
pub struct Output<'a> {
    pub tool: &'static str,
    pub version: &'static str,
    pub generated_unix: u64,
    pub domains: &'a [String],
    pub rounds: u32,
    pub timeout_ms: u64,
    pub results: &'a [ResolverReport],
    pub recommendation: &'a Recommendation,
}

fn ms(v: Option<f64>) -> String {
    v.map_or("-".to_string(), |x| format!("{x:.1} ms"))
}

pub fn hijack_label(r: &ResolverReport) -> String {
    match &r.hijack {
        Hijack::Clean => "ok".into(),
        Hijack::Redirected { .. } => "REDIRECT".into(),
        Hijack::Unknown => "?".into(),
    }
}

pub fn dnssec_label(r: &ResolverReport) -> String {
    if r.dnssec_seen == 0 {
        "-".into()
    } else if r.validates_dnssec() {
        format!("AD {}/{}", r.dnssec_ad, r.dnssec_seen)
    } else {
        "no AD".into()
    }
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n - 1).collect();
        t.push('…');
        t
    }
}

pub fn text_table(results: &[ResolverReport], rec: &Recommendation) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{:>2}  {:<20} {:<22} {:>10} {:>10} {:>10} {:>5} {:>4}  {:<10} {}\n",
        "#", "Resolver", "Address", "Cached", "Uncached", "Unc. p90", "OK%", "T/O", "NXDOMAIN", "DNSSEC"
    ));
    for (i, r) in results.iter().enumerate() {
        let rank = if r.score.is_some() { (i + 1).to_string() } else { "-".into() };
        if !r.reachable {
            out.push_str(&format!(
                "{rank:>2}  {:<20} {:<22} {}\n",
                trunc(&r.name, 20),
                trunc(&r.address, 22),
                r.errors.first().map_or("no answer", |s| s.as_str())
            ));
            continue;
        }
        out.push_str(&format!(
            "{rank:>2}  {:<20} {:<22} {:>10} {:>10} {:>10} {:>5.0} {:>4}  {:<10} {}\n",
            trunc(&r.name, 20),
            trunc(&r.address, 22),
            ms(r.cached.as_ref().map(|s| s.median)),
            ms(r.uncached.as_ref().map(|s| s.median)),
            ms(r.uncached.as_ref().map(|s| s.p90)),
            r.success_rate * 100.0,
            r.timeouts,
            hijack_label(r),
            dnssec_label(r)
        ));
    }
    out.push('\n');
    match (&rec.name, &rec.address) {
        (Some(n), Some(a)) => out.push_str(&format!(
            "Recommendation: {n} ({a}) — confidence: {:?}\n  {}\n",
            rec.confidence, rec.note
        )),
        _ => out.push_str(&format!("Recommendation: none\n  {}\n", rec.note)),
    }
    for r in results {
        if let Hijack::Redirected { addresses } = &r.hijack {
            out.push_str(&format!(
                "Warning: {} answered a nonexistent name with {} (NXDOMAIN redirection). Typos may lead to ad or tracking pages.\n",
                r.name,
                addresses.join(", ")
            ));
        }
    }
    for r in results.iter().filter(|r| r.reachable && r.score.is_none()) {
        out.push_str(&format!("Note: {} replied but never with an answer: {}\n", r.name, r.errors.first().map_or("", |s| s.as_str())));
    }
    out
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Horizontal SVG bar chart.
fn bar_chart(title: &str, items: &[(String, f64, &str)]) -> String {
    let max = items.iter().map(|i| i.1).fold(1.0f64, f64::max);
    let row = 26;
    let h = 30 + items.len() * row;
    let mut s = format!(
        "<h2>{}</h2><svg width=\"760\" height=\"{h}\" role=\"img\" aria-label=\"{}\">",
        escape(title),
        escape(title)
    );
    for (i, (label, v, color)) in items.iter().enumerate() {
        let y = 10 + i * row;
        let w = (v / max * 440.0).max(2.0);
        s.push_str(&format!(
            "<text x=\"200\" y=\"{}\" text-anchor=\"end\" class=\"l\">{}</text><rect x=\"210\" y=\"{y}\" width=\"{w:.1}\" height=\"18\" rx=\"3\" fill=\"{color}\"/><text x=\"{:.1}\" y=\"{}\" class=\"v\">{v:.1} ms</text>",
            y + 14,
            escape(&trunc(label, 28)),
            215.0 + w,
            y + 14
        ));
    }
    s.push_str("</svg>");
    s
}

pub fn html(out: &Output) -> String {
    let rec_name = out.recommendation.name.clone().unwrap_or_default();
    let color = |r: &ResolverReport| {
        if r.hijacked() {
            "#d9534f"
        } else if !rec_name.is_empty() && r.name == rec_name && Some(&r.address) == out.recommendation.address.as_ref() {
            "#2e9d5b"
        } else {
            "#4a7bd0"
        }
    };
    let answered: Vec<&ResolverReport> = out.results.iter().filter(|r| r.cached.is_some()).collect();
    let cached: Vec<(String, f64, &str)> = answered
        .iter()
        .map(|r| (r.name.clone(), r.cached.as_ref().map_or(0.0, |s| s.median), color(r)))
        .collect();
    let uncached: Vec<(String, f64, &str)> = answered
        .iter()
        .filter(|r| r.uncached.is_some())
        .map(|r| (r.name.clone(), r.uncached.as_ref().map_or(0.0, |s| s.median), color(r)))
        .collect();
    let mut rows = String::new();
    for (i, r) in out.results.iter().enumerate() {
        let cls = if r.hijacked() { " class=\"bad\"" } else { "" };
        rows.push_str(&format!(
            "<tr{cls}><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{:.0}%</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            if r.score.is_some() { (i + 1).to_string() } else { "-".into() },
            escape(&r.name),
            escape(&r.address),
            ms(r.cached.as_ref().map(|s| s.median)),
            ms(r.uncached.as_ref().map(|s| s.median)),
            ms(r.uncached.as_ref().map(|s| s.p90)),
            r.success_rate * 100.0,
            r.timeouts,
            escape(&match &r.hijack {
                Hijack::Redirected { addresses } => format!("REDIRECT → {}", addresses.join(", ")),
                _ => hijack_label(r),
            }),
            escape(&dnssec_label(r)),
        ));
    }
    let rec = match (&out.recommendation.name, &out.recommendation.address) {
        (Some(n), Some(a)) => format!("<b>{}</b> ({})", escape(n), escape(a)),
        _ => "none".into(),
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>dnsbench report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#222;max-width:960px}}
table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{padding:6px 8px;border-bottom:1px solid #ddd;text-align:left}}
tr.bad td{{background:#fbe9e9}}.rec{{background:#eef7f1;border-left:4px solid #2e9d5b;padding:12px 16px;margin:1rem 0}}
.l{{font-size:13px;fill:#333}}.v{{font-size:12px;fill:#555}}small{{color:#666}}
</style></head><body>
<h1>dnsbench report</h1>
<div class="rec">Recommendation: {rec} — confidence: <b>{conf:?}</b><br>{note}</div>
<table><thead><tr><th>#</th><th>Resolver</th><th>Address</th><th>Cached median</th><th>Uncached median</th><th>Uncached p90</th><th>OK</th><th>Timeouts</th><th>NXDOMAIN check</th><th>DNSSEC</th></tr></thead>
<tbody>{rows}</tbody></table>
{c1}
{c2}
<p><small>{nd} domains × {rounds} rounds, timeout {to} ms. Cached = repeat lookups of popular names; uncached = random subdomains that force a fresh recursive lookup. Green = recommended, red = NXDOMAIN redirection. Generated by dnsbench {ver}.</small></p>
</body></html>
"#,
        conf = out.recommendation.confidence,
        note = escape(&out.recommendation.note),
        c1 = bar_chart("Cached lookup — median latency", &cached),
        c2 = bar_chart("Uncached lookup — median latency", &uncached),
        nd = out.domains.len(),
        rounds = out.rounds,
        to = out.timeout_ms,
        ver = out.version,
    )
}
