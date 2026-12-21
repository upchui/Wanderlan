//! State of the MAC table view: entries, search, grouping and sort order.
//! The search and the grouping serve `wanderlan macs` too.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::net::IpAddr;

use crossterm::event::{KeyCode, KeyEvent};
use wanderlan_core::api::MacEntry;

use super::input::TextInput;

/// Column the entries of a group are sorted by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortKey {
    /// MAC address.
    #[default]
    Mac,
    /// The IP address shown ([`main_ip`]).
    Ip,
    /// DHCP name.
    Name,
    /// Vendor of the card.
    Vendor,
    /// Bridge port.
    Port,
    /// Age of the entry.
    Age,
}

impl SortKey {
    /// Column name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Mac => "MAC",
            Self::Ip => "IP",
            Self::Name => "name",
            Self::Vendor => "vendor",
            Self::Port => "port",
            Self::Age => "age",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::Mac => Self::Ip,
            Self::Ip => Self::Name,
            Self::Name => Self::Vendor,
            Self::Vendor => Self::Port,
            Self::Port => Self::Age,
            Self::Age => Self::Mac,
        }
    }
}

/// What the entries are grouped by.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Group {
    /// By VLAN (no VLAN last).
    #[default]
    Vlan,
    /// By site (this site first).
    Site,
}

impl Group {
    /// As the view says it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Vlan => "VLAN",
            Self::Site => "site",
        }
    }

    /// The order of the groups.
    fn key(self, entry: &MacEntry) -> (bool, u16, String) {
        match self {
            Self::Vlan => (
                entry.vlan.is_none(),
                entry.vlan.unwrap_or_default(),
                String::new(),
            ),
            Self::Site => (
                entry.peer.is_some(),
                0,
                entry_site(entry).unwrap_or_default().to_lowercase(),
            ),
        }
    }

    /// The head of the group of `entry`: `VLAN 20`, `office`.
    pub fn head(self, entry: &MacEntry) -> String {
        match (self, entry.vlan) {
            (Self::Vlan, Some(vid)) => format!("VLAN {vid}"),
            (Self::Vlan, None) => "no VLAN".into(),
            (Self::Site, _) => entry_site(entry).unwrap_or("this site").to_string(),
        }
    }
}

/// A row of the table: the head of a group or an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacRow<'a> {
    /// The head of a group (not selectable) and how many entries it has.
    Head(String, usize),
    /// An entry.
    Entry(&'a MacEntry),
}

/// The MAC table view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacState {
    /// Entries from the daemon.
    pub entries: Vec<MacEntry>,
    /// True once a table arrived.
    pub loaded: bool,
    /// Error of the last request.
    pub error: Option<String>,
    /// Text filter.
    pub filter: TextInput,
    /// Keys go into the filter.
    pub editing: bool,
    /// Grouped by.
    pub group: Group,
    /// Sort column within a group.
    pub sort: SortKey,
    /// Reverse order.
    pub descending: bool,
    /// Selected entry of the visible ones (heads not counted).
    pub selected: usize,
    /// The device selected ([`device_of`]): found again where the rows
    /// change (a new table, the search, the grouping or the order).
    pub selected_device: Option<(String, Option<u16>)>,
    /// The entries the daemon has, where it sent only the newest of them
    /// (the status says so).
    pub total: Option<usize>,
    /// Counts the tables stored.
    table: u64,
    /// The visible entries as arranged last.
    arranged: Arranged,
}

/// What the entries were arranged for (the table, the search, the
/// grouping and the order), and the visible ones in that order: arranged
/// again only when one of them changes, not for every frame.
#[derive(Debug, Clone, Default)]
struct Arranged(RefCell<Option<(ArrangedFor, Vec<usize>)>>);

type ArrangedFor = (u64, String, Group, SortKey, bool);

/// Only a cache: no part of the state.
impl PartialEq for Arranged {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Arranged {}

/// What a row of the table is: the device, by MAC and VLAN.
fn device_of(entry: &MacEntry) -> (String, Option<u16>) {
    (entry.mac.clone(), entry.vlan)
}

/// The site behind the port of an entry: the peer of a tunnel port (as
/// the daemon names it), `None` for a port of this site.
pub fn entry_site(entry: &MacEntry) -> Option<&str> {
    entry.peer.as_deref()
}

/// The IP address the table shows for an entry: its latest IPv4 address,
/// else its latest IPv6 address that is not link-local (else that one),
/// with `+2` where it has two more.
pub fn main_ip(entry: &MacEntry) -> Option<String> {
    let parsed: Vec<(&str, Option<IpAddr>)> = entry
        .ips
        .iter()
        .map(|ip| (ip.as_str(), ip.parse().ok()))
        .collect();
    let link_local = |ip: &Option<IpAddr>| match ip {
        Some(IpAddr::V6(v6)) => v6.is_unicast_link_local(),
        _ => false,
    };
    let main = parsed
        .iter()
        .find(|(_, ip)| matches!(ip, Some(IpAddr::V4(_))))
        .or_else(|| parsed.iter().find(|(_, ip)| !link_local(ip)))
        .or_else(|| parsed.first())?;
    Some(match entry.ips.len() - 1 {
        0 => main.0.to_string(),
        more => format!("{} +{more}", main.0),
    })
}

/// True if `entry` passes every word of a search (lowercase): its MAC or a
/// part of it (also without separators, with `-`, or as Cisco writes it,
/// `5254.0012.3456`), an IP address or a part of one, its name, vendor,
/// VLAN, port or site; `vlan:20` takes VLAN 20 only.
pub fn matches(entry: &MacEntry, words: &[String]) -> bool {
    let vlan = entry.vlan.map(|v| v.to_string()).unwrap_or_default();
    let hex: String = entry.mac.chars().filter(char::is_ascii_hexdigit).collect();
    let texts = [
        entry.port.to_lowercase(),
        entry_site(entry).unwrap_or("this site").to_lowercase(),
        entry.name.as_deref().unwrap_or_default().to_lowercase(),
        entry.vendor.as_deref().unwrap_or_default().to_lowercase(),
    ];
    words.iter().all(|w| {
        if let Some(only) = w.strip_prefix("vlan:") {
            return vlan == only;
        }
        let bare: String = w
            .chars()
            .filter(|c| !matches!(c, ':' | '-' | '.'))
            .collect();
        // With a dot only in groups of four (`10.20` is a part of an IP
        // address, not 10:20 of a MAC).
        let cisco = !w.contains('.')
            || w.split('.')
                .all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit()));
        let mac = cisco
            && !bare.is_empty()
            && bare.chars().all(|c| c.is_ascii_hexdigit())
            && hex.contains(bare.as_str());
        mac || vlan == *w
            || entry.ips.iter().any(|ip| ip.contains(w.as_str()))
            || texts.iter().any(|t| t.contains(w.as_str()))
    })
}

/// The search `filter` in words (lowercase).
pub fn words(filter: &str) -> Vec<String> {
    filter.split_whitespace().map(str::to_lowercase).collect()
}

/// `entries` that pass the search `words`, in groups, each sorted by
/// `sort` (`descending`: the other way round; the groups stay in their
/// order).
pub fn arrange<'a>(
    entries: &'a [MacEntry],
    words: &[String],
    group: Group,
    sort: SortKey,
    descending: bool,
) -> Vec<&'a MacEntry> {
    arranged(entries, words, group, sort, descending)
        .into_iter()
        .filter_map(|i| entries.get(i))
        .collect()
}

/// [`arrange`] as the places of the entries in `entries`. The keys of each
/// entry are taken once, not for every comparison.
fn arranged(
    entries: &[MacEntry],
    words: &[String],
    group: Group,
    sort: SortKey,
    descending: bool,
) -> Vec<usize> {
    struct Keys<'a> {
        at: usize,
        entry: &'a MacEntry,
        group: (bool, u16, String),
        ip: Option<IpAddr>,
        text: Option<String>,
    }
    let mut list: Vec<Keys> = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| matches(e, words))
        .map(|(at, entry)| Keys {
            at,
            entry,
            group: group.key(entry),
            ip: if sort == SortKey::Ip {
                ip_of(entry)
            } else {
                None
            },
            text: match sort {
                SortKey::Name => lower(entry.name.as_deref()),
                SortKey::Vendor => lower(entry.vendor.as_deref()),
                _ => None,
            },
        })
        .collect();
    list.sort_by(|a, b| {
        let primary = match sort {
            SortKey::Mac => Ordering::Equal,
            SortKey::Ip => none_last(a.ip, b.ip),
            SortKey::Name | SortKey::Vendor => none_last(a.text.as_ref(), b.text.as_ref()),
            SortKey::Port => a.entry.port.cmp(&b.entry.port),
            SortKey::Age => none_last(a.entry.age_secs, b.entry.age_secs),
        };
        let order = primary.then_with(|| a.entry.mac.cmp(&b.entry.mac));
        let order = if descending { order.reverse() } else { order };
        a.group.cmp(&b.group).then(order)
    });
    list.into_iter().map(|k| k.at).collect()
}

/// `list` (as [`arrange`] gives it) with the head of each group above it.
pub fn with_heads<'a>(list: &[&'a MacEntry], group: Group) -> Vec<MacRow<'a>> {
    let mut rows = Vec::new();
    let mut at = 0;
    while let Some(first) = list.get(at) {
        let key = group.key(first);
        let count = list[at..]
            .iter()
            .take_while(|e| group.key(e) == key)
            .count();
        rows.push(MacRow::Head(group.head(first), count));
        rows.extend(list[at..at + count].iter().map(|e| MacRow::Entry(e)));
        at += count;
    }
    rows
}

/// "1 device", "3 devices".
pub fn devices(count: usize) -> String {
    format!("{count} device{}", if count == 1 { "" } else { "s" })
}

fn ip_of(entry: &MacEntry) -> Option<IpAddr> {
    main_ip(entry)?.split(' ').next()?.parse().ok()
}

fn lower(text: Option<&str>) -> Option<String> {
    text.map(str::to_lowercase)
}

impl MacState {
    /// Stores a new table.
    pub fn set_entries(&mut self, entries: Vec<MacEntry>) {
        self.entries = entries;
        self.table += 1;
        self.loaded = true;
        self.error = None;
        self.follow();
    }

    /// Selects the visible entry at `at` (the last one beyond the end).
    pub fn select(&mut self, at: usize) {
        self.selected = at;
        self.selected_device = None;
        self.follow();
    }

    /// After the rows changed: the selected device where it still is,
    /// else the entry at the same place (or the last one).
    fn follow(&mut self) {
        let visible = self.visible();
        let found = self
            .selected_device
            .as_ref()
            .and_then(|device| visible.iter().position(|e| device_of(e) == *device));
        let selected = found
            .unwrap_or(self.selected)
            .min(visible.len().saturating_sub(1));
        let device = visible.get(selected).map(|e| device_of(e));
        self.selected = selected;
        self.selected_device = device;
    }

    /// Entries passing the search, in display order ([`arrange`]).
    pub fn visible(&self) -> Vec<&MacEntry> {
        let now: ArrangedFor = (
            self.table,
            self.filter.value().to_string(),
            self.group,
            self.sort,
            self.descending,
        );
        let mut cache = self.arranged.0.borrow_mut();
        if cache.as_ref().is_none_or(|(of, _)| *of != now) {
            let order = arranged(
                &self.entries,
                &words(&now.1),
                self.group,
                self.sort,
                self.descending,
            );
            *cache = Some((now, order));
        }
        cache
            .as_ref()
            .map(|(_, order)| order.iter().filter_map(|&i| self.entries.get(i)).collect())
            .unwrap_or_default()
    }

    /// The rows of the table: the visible entries with the heads of their
    /// groups.
    pub fn rows(&self) -> Vec<MacRow<'_>> {
        with_heads(&self.visible(), self.group)
    }

    /// The row of the table the selected entry is in.
    pub fn selected_row(&self) -> Option<usize> {
        let mut entries = 0;
        self.rows().iter().position(|r| {
            let MacRow::Entry(_) = r else { return false };
            entries += 1;
            entries == self.selected + 1
        })
    }

    /// Selects the entry in row `row` of the table (a click; a head
    /// selects nothing).
    pub fn select_row(&mut self, row: usize) {
        let rows = self.rows();
        if let Some(MacRow::Entry(_)) = rows.get(row) {
            let heads = rows[..row]
                .iter()
                .filter(|r| matches!(r, MacRow::Head(..)))
                .count();
            self.select(row - heads);
        }
    }

    /// Handles a key. Returns false if it is not for the MAC table.
    pub fn handle_key(&mut self, key: &KeyEvent) -> bool {
        if self.editing {
            match key.code {
                KeyCode::Enter => self.editing = false,
                KeyCode::Esc => {
                    self.editing = false;
                    self.filter.set("");
                }
                _ => {
                    self.filter.handle(key);
                }
            }
            self.follow();
            return true;
        }
        let rows = self.visible().len();
        let at = self.selected;
        match key.code {
            KeyCode::Char('/') => self.editing = true,
            KeyCode::Esc if !self.filter.value().is_empty() => self.filter.set(""),
            KeyCode::Char('g') => {
                self.group = match self.group {
                    Group::Vlan => Group::Site,
                    Group::Site => Group::Vlan,
                };
            }
            KeyCode::Char('s') => self.sort = self.sort.next(),
            KeyCode::Char('o') => self.descending = !self.descending,
            KeyCode::Up | KeyCode::Char('k') => self.select(at.saturating_sub(1)),
            KeyCode::Down | KeyCode::Char('j') => self.select(at + 1),
            KeyCode::PageUp => self.select(at.saturating_sub(10)),
            KeyCode::PageDown => self.select(at + 10),
            KeyCode::Home => self.select(0),
            KeyCode::End => self.select(rows),
            _ => return false,
        }
        self.follow();
        true
    }
}

fn none_last<T: Ord>(a: Option<T>, b: Option<T>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => a.cmp(&b),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use crossterm::event::KeyModifiers;

    use super::*;
    use crate::tui::fixtures;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn macs(state: &MacState) -> Vec<&str> {
        state.visible().iter().map(|e| e.mac.as_str()).collect()
    }

    fn search(state: &mut MacState, text: &str) -> Vec<String> {
        state.filter.set(text);
        macs(state).into_iter().map(str::to_string).collect()
    }

    /// The entries are arranged once for a table, a search, a grouping and
    /// an order, not again for every frame.
    #[test]
    fn the_table_is_arranged_only_when_it_changes() {
        let mut state = MacState::default();
        state.set_entries(fixtures::macs());
        let all = state.visible().len();
        let arranged = |s: &MacState| {
            s.arranged
                .0
                .borrow()
                .as_ref()
                .map(|(of, order)| (of.clone(), order.as_ptr()))
        };
        let before = arranged(&state);
        assert_eq!(state.visible().len(), all);
        assert_eq!(arranged(&state), before);
        state.filter.set("office");
        assert!(state.visible().len() < all);
        let searched = arranged(&state);
        assert_ne!(searched, before);
        // A new table (the selection asks for its rows at once).
        state.set_entries(fixtures::macs());
        assert_ne!(arranged(&state), searched);
    }

    #[test]
    fn the_search_finds_macs_ips_names_vendors_and_sites() {
        let mut state = MacState::default();
        state.set_entries(fixtures::macs());
        state.handle_key(&key(KeyCode::Char('/')));
        for c in "office 20".chars() {
            state.handle_key(&key(KeyCode::Char(c)));
        }
        state.handle_key(&key(KeyCode::Enter));
        assert!(!state.editing);
        assert_eq!(macs(&state), ["52:54:00:12:34:56"]);
        state.handle_key(&key(KeyCode::Esc));
        assert_eq!(state.visible().len(), fixtures::macs().len());
        // The MAC as written elsewhere, a part of an IP address, the name,
        // the vendor, the VLAN only.
        for text in [
            "5254.0012.3456",
            "0012.3456",
            "52-54-00-12-34-56",
            "525400123456",
            "00:12",
            "0012",
        ] {
            assert_eq!(search(&mut state, text), ["52:54:00:12:34:56"], "{text}");
        }
        assert_eq!(search(&mut state, "10.20.0."), ["52:54:00:12:34:56"]);
        // A part of an IP address, not 00:12 of a MAC.
        assert!(search(&mut state, "0.12").is_empty());
        assert_eq!(search(&mut state, "fd00:20::7"), ["52:54:00:ab:cd:ef"]);
        assert_eq!(search(&mut state, "PRINTER"), ["52:54:00:12:34:56"]);
        assert_eq!(search(&mut state, "raspberry"), ["b8:27:eb:3a:00:01"]);
        assert_eq!(search(&mut state, "vlan:30"), ["52:54:00:aa:00:01"]);
    }

    #[test]
    fn groups_by_vlan_or_site_each_sorted() {
        let mut state = MacState::default();
        state.set_entries(fixtures::macs());
        let heads = |state: &MacState| -> Vec<String> {
            state
                .rows()
                .iter()
                .filter_map(|r| match r {
                    MacRow::Head(head, count) => Some(format!("{head} {count}")),
                    MacRow::Entry(_) => None,
                })
                .collect()
        };
        assert_eq!(
            heads(&state),
            ["VLAN 10 2", "VLAN 20 2", "VLAN 30 1", "no VLAN 1"]
        );
        assert_eq!(state.rows()[1], MacRow::Entry(&state.entries[1]));
        // The selection skips the heads; a click on one selects nothing.
        state.handle_key(&key(KeyCode::Down));
        state.handle_key(&key(KeyCode::Down));
        assert_eq!(state.selected_row(), Some(4));
        state.select_row(3);
        assert_eq!(state.selected, 2);
        state.select_row(5);
        assert_eq!(state.selected_row(), Some(5));
        state.select_row(6);
        assert_eq!(state.selected_row(), Some(5));
        // By site: this site first.
        state.handle_key(&key(KeyCode::Char('g')));
        assert_eq!(
            heads(&state),
            ["this site 2", "cabin 1", "lab 1", "office 2"]
        );
        // Sorted within the groups, by name: those without last.
        state.sort = SortKey::Name;
        assert_eq!(
            macs(&state)[..2],
            ["3c:ec:ef:00:11:22", "02:00:00:00:00:01"]
        );
        state.handle_key(&key(KeyCode::Char('o')));
        assert_eq!(
            macs(&state)[..2],
            ["02:00:00:00:00:01", "3c:ec:ef:00:11:22"]
        );
        assert_eq!(heads(&state)[0], "this site 2");
        // The selection stays with its device: grouped anew, and in a new
        // table without the one before it.
        let selected = |state: &MacState| state.visible()[state.selected].mac.clone();
        state.handle_key(&key(KeyCode::Char('g')));
        state.select_row(2);
        assert_eq!(selected(&state), "b8:27:eb:3a:00:01");
        state.handle_key(&key(KeyCode::Char('g')));
        assert_eq!(selected(&state), "b8:27:eb:3a:00:01");
        let mut fewer = fixtures::macs();
        fewer.retain(|e| e.mac != "02:00:00:00:00:01");
        state.set_entries(fewer);
        assert_eq!(selected(&state), "b8:27:eb:3a:00:01");
        // The address shown: IPv4 first, else one not link-local.
        let shown: Vec<Option<String>> = fixtures::macs().iter().map(main_ip).collect();
        assert_eq!(shown[0].as_deref(), Some("10.20.0.5 +1"));
        assert_eq!(shown[2].as_deref(), Some("fd00:20::7 +1"));
        assert_eq!(shown[4], None);
    }

    #[test]
    fn port_sites() {
        let entry = |port: &str, peer: Option<&str>| MacEntry {
            mac: "02:00:00:00:00:01".into(),
            vlan: Some(20),
            port: port.into(),
            age_secs: None,
            peer: peer.map(str::to_string),
            ips: Vec::new(),
            name: None,
            vendor: None,
        };
        // As the daemon names it: a tunnel is named by the identity.
        assert_eq!(
            entry_site(&entry("vxk3faaaaaaaaaa", Some("office"))),
            Some("office")
        );
        assert_eq!(entry_site(&entry("ens19", None)), None);
        // The filter finds it by its site.
        let mut state = MacState::default();
        state.set_entries(vec![
            entry("vxk3faaaaaaaaaa", Some("office")),
            entry("ens19", None),
        ]);
        state.filter.set("office");
        assert_eq!(state.visible().len(), 1);
    }
}
