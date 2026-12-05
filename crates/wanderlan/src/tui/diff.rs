//! Unified diff of the canonical configuration texts.

/// Kind of a diff line, for colouring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    /// `---`/`+++` file header.
    Header,
    /// `@@ ... @@` hunk header.
    Hunk,
    /// Added line.
    Added,
    /// Removed line.
    Removed,
    /// Unchanged context line.
    Context,
    /// Remark such as "unchanged".
    Note,
}

/// One line of a rendered diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffLine {
    /// Kind of the line.
    pub kind: DiffKind,
    /// Text including the `+`/`-`/` ` prefix.
    pub text: String,
}

impl DiffLine {
    fn new(kind: DiffKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }
}

/// Names a site by its identity (as the TOML headers quote it).
pub type Names<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Unified diff of one file with three lines of context; every hunk header
/// names the sections its changed lines are in ("site hq", "network").
/// `top` names the lines before the first section. Returns a single note
/// line if the texts are equal.
pub fn file_diff(
    name: &str,
    (old, new): (&str, &str),
    (old_label, new_label): (&str, &str),
    top: &str,
    names: Names,
) -> Vec<DiffLine> {
    if old == new {
        return vec![DiffLine::new(DiffKind::Note, format!("{name}: unchanged"))];
    }
    let text = wanderlan_core::config::unified_diff(
        &format!("{name} ({old_label})"),
        old,
        &format!("{name} ({new_label})"),
        new,
    );
    let mut lines = unified_lines(&text);
    name_hunks(
        &mut lines,
        &sections(old, top, names),
        &sections(new, top, names),
    );
    lines
}

/// The lines of a unified diff (two header lines first), each with its
/// kind.
pub fn unified_lines(text: &str) -> Vec<DiffLine> {
    text.lines()
        .enumerate()
        .map(|(i, line)| {
            let kind = if i < 2 {
                DiffKind::Header
            } else if line.starts_with("@@") {
                DiffKind::Hunk
            } else if line.starts_with('+') {
                DiffKind::Added
            } else if line.starts_with('-') {
                DiffKind::Removed
            } else if line.starts_with('\\') {
                DiffKind::Note
            } else {
                DiffKind::Context
            };
            DiffLine::new(kind, line)
        })
        .collect()
}

/// The section each line of a configuration text is in: named by the
/// header above it (`[network]`, `[site."<id>"]`, `[tunnels."<id>"]`); the
/// comments and blank lines right above a header belong to it.
fn sections(text: &str, top: &str, names: Names) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut current = top.to_string();
    for (i, line) in lines.iter().enumerate() {
        if let Some(header) = line.strip_prefix('[') {
            current = section_name(header, names);
            // Its comment (and the blank line before it) are its own.
            for j in (0..i).rev() {
                let above = lines[j].trim();
                if !(above.is_empty() || above.starts_with('#')) {
                    break;
                }
                out[j].clone_from(&current);
            }
        }
        out.push(current.clone());
    }
    out
}

/// "network", "site hq" or "this host: tunnel to hq" for a header without
/// its `[`.
fn section_name(header: &str, names: Names) -> String {
    let inner = header.trim_start_matches('[');
    let inner = inner.split(']').next().unwrap_or(inner);
    let (kind, rest) = inner.split_once('.').unwrap_or((inner, ""));
    let id = rest.trim_start_matches('"').split('"').next().unwrap_or("");
    let who = || names(id).unwrap_or_else(|| id.to_string());
    match kind {
        "site" => format!("site {}", who()),
        "tunnels" => format!("this host: tunnel to {}", who()),
        _ => kind.to_string(),
    }
}

/// Appends to every hunk header the sections of its added and removed
/// lines, so that a change shows whose it is (the context above it may be
/// another site's).
fn name_hunks(lines: &mut [DiffLine], old: &[String], new: &[String]) {
    fn add(name: Option<&String>, named: &mut Vec<String>) {
        if let Some(n) = name
            && !n.is_empty()
            && !named.contains(n)
        {
            named.push(n.clone());
        }
    }
    fn flush(lines: &mut [DiffLine], hunk: Option<usize>, named: &mut Vec<String>) {
        if let Some(h) = hunk
            && !named.is_empty()
        {
            let text = format!("{} {}", lines[h].text, named.join(", "));
            lines[h].text = text;
        }
        named.clear();
    }
    // `-12,7` or `+12`: the first line (from 1), as an index.
    fn start(range: &str) -> usize {
        let first = range.split(',').next().unwrap_or("0");
        first.parse::<usize>().unwrap_or(1).saturating_sub(1)
    }
    let mut hunk: Option<usize> = None;
    let (mut at_old, mut at_new) = (0usize, 0usize);
    let mut named: Vec<String> = Vec::new();
    for i in 0..lines.len() {
        match lines[i].kind {
            DiffKind::Hunk => {
                flush(lines, hunk, &mut named);
                hunk = Some(i);
                let mut ranges = lines[i].text.split_whitespace().skip(1);
                at_old = ranges
                    .next()
                    .map_or(0, |r| start(r.trim_start_matches('-')));
                at_new = ranges
                    .next()
                    .map_or(0, |r| start(r.trim_start_matches('+')));
            }
            DiffKind::Removed => {
                add(old.get(at_old), &mut named);
                at_old += 1;
            }
            DiffKind::Added => {
                add(new.get(at_new), &mut named);
                at_new += 1;
            }
            DiffKind::Context => {
                at_old += 1;
                at_new += 1;
            }
            DiffKind::Header | DiffKind::Note => {}
        }
    }
    flush(lines, hunk, &mut named);
}

/// Diff of both configuration files: `network.toml` first, then `local.toml`.
pub fn config_diff(
    old: (&str, &str),
    new: (&str, &str),
    labels: (&str, &str),
    names: Names,
) -> Vec<DiffLine> {
    let mut lines = file_diff("network.toml", (old.0, new.0), labels, "", names);
    lines.push(DiffLine::new(DiffKind::Note, ""));
    lines.extend(file_diff(
        "local.toml",
        (old.1, new.1),
        labels,
        "this host",
        names,
    ));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_names(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn classifies_lines() {
        let lines = file_diff(
            "network.toml",
            ("a\nb\nc\n", "a\nB\nc\n"),
            ("running", "draft"),
            "",
            &no_names,
        );
        let kinds: Vec<DiffKind> = lines.iter().map(|l| l.kind).collect();
        assert_eq!(
            kinds,
            [
                DiffKind::Header,
                DiffKind::Header,
                DiffKind::Hunk,
                DiffKind::Context,
                DiffKind::Removed,
                DiffKind::Added,
                DiffKind::Context,
            ]
        );
        assert_eq!(lines[0].text, "--- network.toml (running)");
        assert_eq!(lines[1].text, "+++ network.toml (draft)");
        assert_eq!(lines[4].text, "-b");
        assert_eq!(lines[5].text, "+B");
    }

    #[test]
    fn equal_texts_give_a_note() {
        let lines = config_diff(("m", "l\n"), ("m", "l2\n"), ("a", "b"), &no_names);
        assert_eq!(
            lines[0],
            DiffLine::new(DiffKind::Note, "network.toml: unchanged")
        );
        assert!(lines.iter().any(|l| l.text == "+l2"));
        assert!(lines.iter().any(|l| l.text.ends_with("@@ this host")));
    }

    /// A change at the end of one site has the next site's name in its
    /// context: the hunk names the site whose line changed.
    #[test]
    fn every_hunk_names_its_sites() {
        let site = |id: &str, name: &str, vlans: &str| {
            format!("\n[site.\"{id}\"]\nname = \"{name}\"\nvlans = \"{vlans}\"\n")
        };
        let network = |hq: &str, shop: &str| {
            format!(
                "[network]\nvlans = \"10-50\"\n{}{}",
                site("k1", "hq", hq),
                site("k2", "shop", shop)
            )
        };
        let names = |id: &str| (id == "k1").then(|| "hq".to_string());
        let old = network("10-50", "10-50");
        let hunks = |new: &str| -> Vec<String> {
            file_diff("network.toml", (&old, new), ("a", "b"), "", &names)
                .into_iter()
                .filter(|l| l.kind == DiffKind::Hunk)
                .map(|l| l.text)
                .collect()
        };
        let changed = hunks(&network("10-20", "10-50"));
        assert_eq!(changed.len(), 1);
        assert!(changed[0].ends_with("@@ site hq"), "{changed:?}");
        // An identity without a name is shown as it is.
        let changed = hunks(&network("10-50", "20"));
        assert!(changed[0].ends_with("@@ site k2"), "{changed:?}");
    }
}
