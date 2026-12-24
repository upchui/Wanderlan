//! Compact formatting of values for tables.

use std::time::{Duration, UNIX_EPOCH};

use unicode_width::{UnicodeWidthChar as _, UnicodeWidthStr as _};
use wanderlan_core::identity::SiteId;

#[cfg(test)]
thread_local! {
    /// The time of the views in a test ([`set_now`]); none: the real one.
    static NOW: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// The views of this test (its thread) have the time `now` from here on, so
/// that no second passes between what it shows and what it expects.
#[cfg(test)]
pub fn set_now(now: u64) {
    NOW.set(Some(now));
}

/// The time now, in seconds since the epoch.
pub fn now() -> u64 {
    #[cfg(test)]
    if let Some(now) = NOW.get() {
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// An age in seconds: `12s`, `5m`, `3h`, `2d`.
pub fn age(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86_399 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

/// A round-trip time in milliseconds.
pub fn rtt(ms: f64) -> String {
    if ms < 10.0 {
        format!("{ms:.1}ms")
    } else {
        format!("{ms:.0}ms")
    }
}

/// A bit rate without unit suffix: `950`, `12.5k`, `1.2M`, `3.4G`. The
/// unit follows the rounded value (999 999 is `1.0M`, never `1000.0k`).
pub fn rate(bps: u64) -> String {
    if bps < 1000 {
        return bps.to_string();
    }
    #[allow(clippy::cast_precision_loss)]
    let v = bps as f64;
    let units = [(1e3, "k"), (1e6, "M"), (1e9, "G"), (1e12, "T")];
    for (i, (div, unit)) in units.iter().enumerate() {
        let x = v / div;
        if x < 999.95 || i == units.len() - 1 {
            return format!("{x:.1}{unit}");
        }
    }
    String::new()
}

/// A bit rate with its unit: `950 bit/s`, `12.5 kbit/s`, `1.2 Mbit/s`.
pub fn rate_unit(bps: u64) -> String {
    let short = rate(bps);
    match short.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => format!("{} {c}bit/s", &short[..i]),
        _ => format!("{short} bit/s"),
    }
}

/// A byte count: `950 B`, `12.5 KB`, `1.2 MB`, `3.4 GB`, `1.1 TB`.
pub fn bytes(n: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let v = n as f64;
    if n < 1000 {
        format!("{n} B")
    } else if v < 1e6 {
        format!("{:.1} KB", v / 1e3)
    } else if v < 1e9 {
        format!("{:.1} MB", v / 1e6)
    } else if v < 1e12 {
        format!("{:.1} GB", v / 1e9)
    } else {
        format!("{:.1} TB", v / 1e12)
    }
}

/// A duration as written in the configuration (`5m`, `90s`).
pub fn duration(d: Duration) -> String {
    humantime::format_duration(d).to_string()
}

/// First 12 characters of a fingerprint.
pub fn short_fingerprint(fingerprint: &str) -> &str {
    fingerprint.get(..12).unwrap_or(fingerprint)
}

/// Date (`2026-11-24`) and time of day (`10:00:01`) of a Unix time in
/// milliseconds, in UTC.
pub fn clock(time_ms: u64) -> (String, String) {
    let stamp =
        humantime::format_rfc3339_seconds(UNIX_EPOCH + Duration::from_millis(time_ms)).to_string();
    let date = stamp.get(..10).unwrap_or_default().to_string();
    let time = stamp.get(11..19).unwrap_or_default().to_string();
    (date, time)
}

/// Like [`clock`], for a time `offset` seconds away from UTC.
pub fn clock_at(time_ms: u64, offset: i32) -> (String, String) {
    let shifted = i64::try_from(time_ms).unwrap_or(i64::MAX) + i64::from(offset) * 1000;
    clock(u64::try_from(shifted).unwrap_or_default())
}

/// How much of `text` fits into `width` columns of the terminal: the bytes
/// of the longest start that does, and its columns. A character is
/// measured with what goes with it, as the terminal draws it: the marks
/// after it, a variation selector (an emoji in emoji style is two
/// columns), a keycap mark, and an emoji joined to it by a zero width
/// joiner; a wide character takes two columns, a combining one none.
pub fn fitting(text: &str, width: usize) -> (usize, usize) {
    let mut used = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((at, first)) = chars.next() {
        let mut end = at + first.len_utf8();
        while let Some(&(next_at, next)) = chars.peek() {
            let joined = next == '\u{200d}';
            if !joined && next.width().unwrap_or_default() > 0 {
                break;
            }
            chars.next();
            end = next_at + next.len_utf8();
            // The emoji after a joiner goes with it.
            if joined && let Some((after_at, after)) = chars.next() {
                end = after_at + after.len_utf8();
            }
        }
        let w = text[at..end].width();
        if used + w > width {
            return (at, used);
        }
        used += w;
    }
    (text.len(), used)
}

/// Splits a text into lines of at most `width` columns of the terminal
/// ([`fitting`]), breaking at spaces where possible. A word longer than a
/// line is broken where the line ends, a character wider than a line goes
/// on one of its own: each line takes at least one character.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut used = 0;
    for word in text.split_whitespace() {
        let mut rest = word;
        while !rest.is_empty() {
            let sep = usize::from(used > 0);
            let (end, columns) = fitting(rest, width.saturating_sub(used + sep));
            if end == rest.len() {
                if sep == 1 {
                    line.push(' ');
                }
                line.push_str(rest);
                used += sep + columns;
                break;
            }
            if used > 0 {
                lines.push(std::mem::take(&mut line));
                used = 0;
                continue;
            }
            // Longer than a line on its own: broken where it ends.
            let end = if end == 0 {
                rest.chars().next().map_or(rest.len(), char::len_utf8)
            } else {
                end
            };
            lines.push(rest[..end].to_string());
            rest = &rest[end..];
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// `server` or `client`, without the uplink (where the site name is next to
/// it, e.g. in the VLAN mappings).
pub fn kind(uplink: Option<&str>) -> &'static str {
    if uplink.is_some() { "client" } else { "server" }
}

/// A site name with its kind: `marcel (client)`.
pub fn site_with_kind(
    network: &wanderlan_core::config::Network,
    site: &wanderlan_core::config::Site,
) -> String {
    let uplink = site.uplink.map(|up| network.label(up));
    format!("{} ({})", network.label(site.id), kind(uplink.as_deref()))
}

/// The tunnel of a client, from its server: `hq → marcel`; its VLAN
/// mappings and breakouts are at its end. A server has no such tunnel:
/// `home (server)`.
pub fn tunnel(network: &wanderlan_core::config::Network, site: SiteId) -> String {
    match network.site(site).map(|s| s.uplink) {
        Some(Some(up)) => format!("{} → {}", network.label(up), network.label(site)),
        Some(None) => format!("{} (server)", network.label(site)),
        None => network.label(site),
    }
}

/// The gateway (UPnP, NAT-PMP) of a breakout as lines: how many ports are
/// open and how they reach the internet, then each port (`now`: seconds
/// since the epoch, for what is left of a lease).
pub fn upnp_lines(u: &wanderlan_core::api::UpnpStatus, now: u64) -> Vec<String> {
    let mut out = vec![format!(
        "UPnP{}: {} port{} open; {}",
        if u.natpmp { "" } else { " (NAT-PMP off)" },
        u.mappings.len(),
        if u.mappings.len() == 1 { "" } else { "s" },
        u.upstream
    )];
    for m in &u.mappings {
        let left = m.expires.map_or_else(
            || "until it ends".to_string(),
            |t| {
                format!(
                    "{} left",
                    duration(Duration::from_secs(t.saturating_sub(now)))
                )
            },
        );
        let via = match m.via {
            wanderlan_core::upnp::Via::Upnp => "UPnP",
            wanderlan_core::upnp::Via::NatPmp => "NAT-PMP",
        };
        let name = if m.description.is_empty() {
            String::new()
        } else {
            format!(" \"{}\"", m.description)
        };
        out.push(format!(
            "  {} {} → {}:{}{name} ({via}, {left})",
            m.proto.upper(),
            m.external,
            m.client,
            m.port
        ));
    }
    out
}

/// The IPv6 routers a breakout learned in its VLAN (IPv6 breaks out only
/// to them): `IPv6 routers: 00:00:5e:00:02:01 (seen 5m ago)`.
pub fn routers6(routers: &[wanderlan_core::api::Router6]) -> String {
    if routers.is_empty() {
        return "IPv6 routers: none seen yet (IPv6 goes through the tunnel until one is)".into();
    }
    let list: Vec<String> = routers
        .iter()
        .map(|r| format!("{} (seen {} ago)", r.mac, age(r.age_secs)))
        .collect();
    format!("IPv6 routers: {}", list.join(", "))
}

/// Why the firewall of the server site should reject rather than block,
/// for the breakout check.
pub const CHECK_REJECT_HINT: &str = "Set the firewall's Block rules to Reject: \
    Reject answers what it refuses (TCP reset, ICMP unreachable), so wanderlan sees a \
    refusal at once and unambiguously; Block drops silently, and no answer can also be \
    a lost packet or a router that limits its answers";

/// [`CHECK_REJECT_HINT`] in one line.
pub const CHECK_REJECT_TIP: &str =
    "Tip: switch the Block rules to Reject: refusals show at once and unambiguously";

/// Which way of the breakout check suits which firewall.
pub const CHECK_MODE_HINT: &str = "firewall (TTL 1) is right only for pfSense/OPNsense; for Linux firewalls use behind or destination";

/// [`CHECK_REJECT_TIP`] for strict mode, where a Block rule costs time.
pub fn check_strict_tip(wait_ms: u32) -> String {
    format!(
        "Tip: the firewall has Block rules: every refused connection waits {wait_ms} ms. Switch them to Reject"
    )
}

/// The breakout check as set: `firewall: no answer in 1000 ms is refused,
/// verdicts hold 60 s`; in strict mode (`outage`: how long an "allowed"
/// holds while the server is away) `strict, firewall: …`.
pub fn check_setting(
    mode: &str,
    silent: &str,
    remember_secs: u32,
    wait_ms: u32,
    outage: Option<u32>,
) -> String {
    if mode == "off" {
        return "off".into();
    }
    if let Some(outage) = outage {
        let away = match outage {
            0 => ", none while the server is away".to_string(),
            secs if secs == remember_secs => String::new(),
            secs => format!(", an allowed one {secs} s while the server is away"),
        };
        return format!(
            "strict, {mode}: no answer in {wait_ms} ms is refused, verdicts hold {remember_secs} s{away}"
        );
    }
    let silent = if silent == "allow" {
        "passes"
    } else {
        "is refused"
    };
    format!("{mode}: no answer in {wait_ms} ms {silent}, verdicts hold {remember_secs} s")
}

/// The gateways a breakout check asks, where they are set: `gateway
/// 10.20.0.1 (02:00:5e:00:01:0a), 10.20.0.2 (does not answer)`.
pub fn check_gateways(c: &wanderlan_core::api::BreakoutCheckStatus) -> Option<String> {
    if c.gateways.is_empty() {
        return None;
    }
    let each: Vec<String> = c
        .gateways
        .iter()
        .map(|g| match &g.mac {
            Some(mac) if *mac == g.gateway => mac.clone(),
            Some(mac) => format!("{} ({mac})", g.gateway),
            None => format!("{} (does not answer)", g.gateway),
        })
        .collect();
    Some(format!("gateway {}", each.join(", ")))
}

/// The counters of a breakout check: `40 tested (35 passed, 3 refused, 2
/// without an answer), 1 untested, 3 cut`; in strict mode nothing passes
/// untested and nothing is cut.
pub fn check_counters(c: &wanderlan_core::api::BreakoutCheckStatus) -> String {
    let tested = format!(
        "{} tested ({} passed, {} refused, {} without an answer)",
        c.checked, c.passed, c.refused, c.unanswered
    );
    if c.strict() {
        return tested;
    }
    format!("{tested}, {} untested, {} cut", c.unchecked, c.cut)
}

/// A strict breakout that is closed for new connections (`now`: seconds
/// since the epoch): since when and why, and how long what was let through
/// before still works.
pub fn check_closed(c: &wanderlan_core::api::BreakoutCheckStatus, now: u64) -> Option<String> {
    let closed = c.closed.as_ref()?;
    let rest = if closed.remembered == 0 {
        "no remembered target works any more".to_string()
    } else {
        format!(
            "{} remembered target{} still work{} for up to {}",
            closed.remembered,
            if closed.remembered == 1 { "" } else { "s" },
            if closed.remembered == 1 { "s" } else { "" },
            age(closed.remembered_secs.into())
        )
    };
    Some(format!(
        "CLOSED for new connections for {}: {}. Running connections go on; {rest}",
        age(now.saturating_sub(closed.since)),
        closed.text
    ))
}

/// The connections that wait at a strict breakout: `held: 3 now, 412 in
/// total; wait 14 ms on average, 61 ms at most (last 10 minutes)`.
pub fn check_held(c: &wanderlan_core::api::BreakoutCheckStatus) -> Option<String> {
    let held = c.held.as_ref()?;
    let wait = match (held.wait_mean_ms, held.wait_max_ms) {
        (Some(mean), Some(most)) => {
            format!("; wait {mean} ms on average, {most} ms at most (last 10 minutes)")
        }
        _ => String::new(),
    };
    Some(format!(
        "held: {} now, {} in total{wait}",
        held.now, held.total
    ))
}

/// What a strict breakout refused without a verdict: `refused without a
/// verdict: 5 (server away 4, too many 1)`.
pub fn check_refusals(c: &wanderlan_core::api::BreakoutCheckStatus) -> Option<String> {
    let reasons = c.refused_closed.as_ref()?.reasons();
    if reasons.is_empty() {
        return None;
    }
    let all: u64 = reasons.iter().map(|(_, n)| n).sum();
    let each: Vec<String> = reasons
        .iter()
        .map(|(why, n)| format!("{why} {n}"))
        .collect();
    Some(format!(
        "refused without a verdict: {all} ({})",
        each.join(", ")
    ))
}

/// A connection the breakout check cut (`now`: seconds since the epoch):
/// `cut 2m ago: 10.20.0.5 → tcp 203.0.113.5:25 (tcp reset)`; in `strict`
/// mode it was refused and never ran.
pub fn check_cut(f: &wanderlan_core::api::CheckedFlow, strict: bool, now: u64) -> String {
    format!(
        "{} {} ago: {} → {} {} ({})",
        if strict { "refused" } else { "cut" },
        age(now.saturating_sub(f.at)),
        f.device,
        f.proto,
        f.destination,
        f.answer
    )
}

/// The setting a breakout check runs with ([`check_setting`]).
pub fn check_runs(c: &wanderlan_core::api::BreakoutCheckStatus) -> String {
    let outage = c.strict().then(|| c.outage_secs.unwrap_or(c.remember_secs));
    check_setting(&c.mode, &c.silent, c.remember_secs, c.wait_ms, outage)
}

/// The breakout check of a breakout as lines (`now`: seconds since the
/// epoch): the setting, why it pauses or is closed, the counters, the
/// connections it cut lately, and where tests got no answer, the advice to
/// reject.
pub fn check_lines(c: &wanderlan_core::api::BreakoutCheckStatus, now: u64) -> Vec<String> {
    let strict = c.strict();
    let mut out = vec![format!("breakout check {}", check_runs(c))];
    out.extend(check_closed(c, now).map(|l| format!("  {l}")));
    out.extend(check_gateways(c).map(|g| format!("  {g}")));
    if let Some(why) = &c.paused {
        out.push(format!("  paused: {why} (new connections pass untested)"));
    }
    out.push(format!("  {}", check_counters(c)));
    out.extend(check_held(c).map(|l| format!("  {l}")));
    out.extend(check_refusals(c).map(|l| format!("  {l}")));
    out.extend(
        c.recent
            .iter()
            .map(|f| format!("  {}", check_cut(f, strict, now))),
    );
    if strict {
        out.extend(
            c.silent_firewall
                .then(|| format!("  {}", check_strict_tip(c.wait_ms))),
        );
    } else if c.unanswered > 0 {
        out.push(format!("  {CHECK_REJECT_HINT}"));
    }
    out
}

/// A VLAN ID as written: `native` for the untagged traffic, else the
/// number.
pub fn vlan_id(vid: u16) -> String {
    if vid == wanderlan_core::config::NATIVE_VID {
        "native".into()
    } else {
        vid.to_string()
    }
}

/// What a VLAN mapping does: `source VLAN 30 = VLAN 130 at marcel`.
pub fn map_meaning(
    network: &wanderlan_core::config::Network,
    map: &wanderlan_core::config::VlanMap,
) -> String {
    let site = network.label(map.site);
    match map.local {
        wanderlan_core::config::LocalVid::Native => {
            format!("source VLAN {} = untagged at {site}", map.shared)
        }
        wanderlan_core::config::LocalVid::Vid(v) => {
            format!("source VLAN {} = VLAN {v} at {site}", map.shared)
        }
    }
}

/// The role of a site: `server`, or `client of <uplink>`.
pub fn role(uplink: Option<&str>, has_clients: bool) -> String {
    wanderlan_core::topology::role(uplink, has_clients)
}

/// True if a site of the status has clients of its own.
pub fn serves(sites: &[wanderlan_core::api::SiteSummary], name: &str) -> bool {
    sites.iter().any(|s| s.uplink.as_deref() == Some(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_and_rates() {
        assert_eq!(age(5), "5s");
        assert_eq!(age(125), "2m");
        assert_eq!(age(7300), "2h");
        assert_eq!(age(200_000), "2d");
        assert_eq!(rate(950), "950");
        assert_eq!(rate(12_500), "12.5k");
        assert_eq!(rate(1_200_000), "1.2M");
        assert_eq!(rate(3_400_000_000), "3.4G");
        // The unit follows the rounded value.
        assert_eq!(rate(999_999), "1.0M");
        assert_eq!(rate(999_949), "999.9k");
        assert_eq!(rate_unit(12_500), "12.5 kbit/s");
        assert_eq!(rate_unit(950), "950 bit/s");
        assert_eq!(rtt(1.234), "1.2ms");
        assert_eq!(rtt(23.6), "24ms");
        let router = wanderlan_core::api::Router6 {
            mac: "00:00:5e:00:02:01".into(),
            age_secs: 310,
        };
        assert_eq!(
            routers6(&[router]),
            "IPv6 routers: 00:00:5e:00:02:01 (seen 5m ago)"
        );
        assert!(routers6(&[]).contains("none seen yet"));
    }

    #[test]
    fn clock_is_utc() {
        assert_eq!(
            clock(1_795_000_000_000),
            ("2026-11-18".to_string(), "11:06:40".to_string())
        );
    }

    #[test]
    fn wraps_at_spaces() {
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(wrap("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(wrap("", 4), [""]);
    }

    /// A line takes the width in columns of the terminal at most: a wide
    /// character two, a combining one none. A character wider than the
    /// line goes on one of its own, and a long text without a space takes
    /// time by its length, not by its square.
    #[test]
    fn wraps_by_the_columns_of_the_terminal() {
        let printer = "\u{30d7}\u{30ea}\u{30f3}\u{30bf}\u{30fc}";
        assert_eq!(
            wrap(&format!("{printer} {printer}"), 6),
            [&printer[..9], &printer[9..], &printer[..9], &printer[9..]]
        );
        let accented = "e\u{301}".repeat(4);
        assert_eq!(wrap(&accented, 4), [accented.as_str()]);
        assert_eq!(wrap(&printer[..6], 1), [&printer[..3], &printer[3..6]]);
        assert_eq!(wrap("ab", 0), ["a", "b"]);
        let long = "x".repeat(1 << 20);
        let lines = wrap(&long, 80);
        assert_eq!(lines.len(), (1 << 20) / 80 + 1);
        assert!(lines.iter().all(|l| l.len() <= 80));
    }
}
