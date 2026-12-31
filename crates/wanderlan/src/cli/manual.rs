//! The manual of wanderlan, `man wanderlan` (`packaging/man/wanderlan.1`:
//! one page with everything), and the shell completions of the package
//! (`packaging/completions/`). They are made from the command lines of
//! `wanderlan` and `wanderland`, `packaging/man/config-keys.toml` and the
//! roff fragments in `packaging/man/`, and checked in, so that no binary
//! runs at build time (arm64 is cross-compiled). A test makes them anew and
//! compares; with `WANDERLAN_REGENERATE=1` it writes them:
//!
//! ```text
//! WANDERLAN_REGENERATE=1 scripts/cargo.sh test -p wanderlan manual
//! ```

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use clap::builder::PossibleValue;
use clap::{Arg, ArgAction, Command, CommandFactory as _};
use clap_complete::Shell;
use clap_mangen::roff::{Inline, Roff, bold, italic, roman};

use super::Args;

/// The command line of the daemon (its file needs nothing but clap and
/// wanderlan-core); only its options are read here.
#[allow(dead_code)]
#[path = "../../../wanderland/src/args.rs"]
mod daemon;

/// The command that writes the files anew.
const REGENERATE: &str = "WANDERLAN_REGENERATE=1 scripts/cargo.sh test -p wanderlan manual";

/// The sections of the page after COMMANDS that are fragments of their own
/// (`packaging/man/<file>`), in their order; CONFIGURATION and DAEMON get
/// generated parts after theirs.
const SECTIONS: [(&str, &str); 8] = [
    ("CONFIGURATION", "configuration.roff"),
    ("CONCEPTS", "concepts.roff"),
    ("DAEMON", "daemon.roff"),
    ("ENVIRONMENT", "environment.roff"),
    ("FILES", "files.roff"),
    ("EXIT STATUS", "exit-status.roff"),
    ("EXAMPLES", "examples.roff"),
    ("SEE ALSO", "see-also.roff"),
];

/// The flags of the commands that change the configuration (their ids).
const CHANGE_FLAGS: [&str; 3] = ["confirm", "dry_run", "timeout"];

/// The heading of the flags of the changes.
const CHANGES: &str = "Applying a change";

/// A space that is never a line break (between an option and its value);
/// `\ ` in the page.
const NBSP: char = '\u{a0}';

/// The longest name of a command that leaves the flags of the changes room
/// on one line of a page of 80 columns: groff fills 78, 7 are the margin and
/// 43 the flags, after a space.
const NAME_BESIDE_FLAGS: usize = 27;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A file of the repository.
fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A fragment of the page, `packaging/man/<name>`.
fn fragment(name: &str) -> String {
    let mut text = read(&format!("packaging/man/{name}"));
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

/// The files of the package that are generated, with what they hold.
fn generated() -> Vec<(&'static str, String)> {
    vec![
        ("packaging/man/wanderlan.1", page()),
        (
            "packaging/completions/wanderlan.bash",
            completion(Shell::Bash),
        ),
        ("packaging/completions/_wanderlan", completion(Shell::Zsh)),
        (
            "packaging/completions/wanderlan.fish",
            completion(Shell::Fish),
        ),
    ]
}

fn completion(shell: Shell) -> String {
    let mut out = Vec::new();
    clap_complete::generate(shell, &mut Args::command(), "wanderlan", &mut out);
    String::from_utf8(out).expect("the completion is UTF-8")
}

/// `man wanderlan`.
fn page() -> String {
    let mut cli = Args::command();
    cli.build();
    let mut daemon = daemon::Args::command();
    daemon.build();
    let mut page = format!(
        ".\\\" The manual of wanderlan, generated from the command lines of wanderlan\n\
         .\\\" and wanderland, packaging/man/config-keys.toml and the fragments in\n\
         .\\\" packaging/man/ (crates/wanderlan/src/cli/manual.rs). Do not edit; run\n\
         .\\\" {REGENERATE}\n\
         .\\\" Left-adjusted and not hyphenated: the page is full of commands,\n\
         .\\\" options and keys (groff's man macros read both at .TH).\n\
         .nr HY 0\n\
         .ds AD l\n\
         .TH WANDERLAN 1 \"\" wanderlan \"wanderlan manual\"\n\
         .SH NAME\n\
         wanderlan \\- your LAN at other sites, as if a long network cable ran there\n"
    );
    let mut roff = Roff::new();
    roff.control("SH", ["SYNOPSIS"]);
    synopsis(&mut roff, "wanderlan", &cli, true);
    roff.control("SY", ["wanderlan"]);
    let mut line = global_items(&cli);
    line.extend([
        roman(" "),
        italic("COMMAND"),
        roman(" ["),
        italic("ARGUMENTS"),
        roman("]"),
    ]);
    roff.text(line);
    roff.control("YS", []);
    synopsis(&mut roff, "wanderland", &daemon, true);
    page += &roff.to_roff();
    page += ".SH DESCRIPTION\n";
    page += &fragment("description.roff");
    let mut roff = Roff::new();
    roff.control("SH", ["OPTIONS"]);
    options(&mut roff, &cli, true);
    page += &roff.to_roff();
    page += ".SH COMMANDS\n";
    page += &fragment("commands.roff");
    page += &changes(&cli);
    let mut roff = Roff::new();
    for sub in visible(&cli) {
        command(&mut roff, &format!("wanderlan {}", sub.get_name()), sub);
    }
    page += &roff.to_roff();
    for (section, file) in SECTIONS {
        page += &format!(".SH {}\n", arg(section));
        page += &fragment(file);
        match section {
            "CONFIGURATION" => page += &configuration(),
            "DAEMON" => {
                let mut roff = Roff::new();
                roff.control("SS", [&*arg("Options of wanderland")]);
                synopsis(&mut roff, "wanderland", &daemon, true);
                options(&mut roff, &daemon, true);
                page += &roff.to_roff();
            }
            _ => {}
        }
    }
    ascii(&page)
}

/// The subsection on the flags of the changes: the commands that take
/// them, each flag, and `changes.roff`.
fn changes(cli: &Command) -> String {
    let takers: Vec<&Command> = visible(cli).filter(|c| changes_something(c)).collect();
    let sample = takers
        .iter()
        .flat_map(|c| std::iter::once(*c).chain(visible(c)))
        .find(|c| takes_changes(c))
        .expect("a command that changes the configuration");
    let mut roff = Roff::new();
    roff.control("SS", [&*arg(CHANGES)]);
    let mut line = vec![roman("The commands that change the configuration (")];
    for (i, c) in takers.iter().enumerate() {
        if i > 0 {
            line.push(roman(", "));
        }
        line.push(bold(c.get_name()));
    }
    line.push(roman(") take these flags:"));
    roff.text(line);
    for flag in sample
        .get_arguments()
        .filter(|a| CHANGE_FLAGS.contains(&a.get_id().as_str()))
    {
        entry(&mut roff, flag);
    }
    roff.control("PP", []);
    roff.to_roff() + &fragment("changes.roff")
}

/// One command, then its subcommands.
fn command(roff: &mut Roff, path: &str, cmd: &Command) {
    roff.control("SS", [&*arg(path)]);
    synopsis(roff, path, cmd, false);
    roff.control("PP", []);
    paragraphs(roff, &about(cmd), "PP");
    let aliases: Vec<&str> = cmd.get_all_aliases().collect();
    if !aliases.is_empty() {
        let mut line = vec![roman("Also called ")];
        for (i, alias) in aliases.iter().enumerate() {
            if i > 0 {
                line.push(roman(if i + 1 == aliases.len() { " or " } else { ", " }));
            }
            line.push(bold(*alias));
        }
        line.push(roman("."));
        roff.control("PP", []);
        roff.text(line);
    }
    options(roff, cmd, false);
    if takes_changes(cmd) {
        let timeout = own(cmd, false)
            .find(|a| a.get_id() == "timeout")
            .expect("--timeout");
        roff.control("TP", []);
        let mut tag = vec![
            bold("--confirm"),
            roman(", "),
            bold("--dry-run"),
            roman(", "),
        ];
        tag.extend(option_name(timeout));
        roff.text(tag);
        roff.text([
            roman("How the change is applied; see "),
            bold(CHANGES),
            roman(" at the start of COMMANDS."),
        ]);
    }
    for sub in visible(cmd) {
        command(roff, &format!("{path} {}", sub.get_name()), sub);
    }
}

/// The synopsis of a command: its arguments, its subcommands, its options
/// and the flags of the changes.
fn synopsis(roff: &mut Roff, name: &str, cmd: &Command, top: bool) {
    roff.control("SY", [&*arg(name)]);
    let mut line: Vec<Inline> = Vec::new();
    let mut add = |item: Vec<Inline>| {
        if !line.is_empty() {
            line.push(roman(" "));
        }
        line.extend(item);
    };
    for a in own(cmd, top).filter(|a| a.is_positional()) {
        add(item(a));
    }
    if cmd.has_subcommands() && !top {
        let mut subs = Vec::new();
        let required = cmd.is_subcommand_required_set();
        if !required {
            subs.push(roman("["));
        }
        for (i, sub) in visible(cmd).enumerate() {
            if i > 0 {
                subs.push(roman("|"));
            }
            subs.push(bold(sub.get_name()));
        }
        if !required {
            subs.push(roman("]"));
        }
        add(subs);
    }
    for a in own(cmd, top).filter(|a| !a.is_positional() && !is_change_flag(cmd, a)) {
        if !top || !["help", "version"].contains(&a.get_id().as_str()) {
            add(item(a));
        }
    }
    if takes_changes(cmd) {
        let timeout = own(cmd, top)
            .find(|a| a.get_id() == "timeout")
            .expect("--timeout");
        // On one line, as they belong together; after a name too long for
        // that, a line may end behind a bar.
        let after = if name.len() > NAME_BESIDE_FLAGS {
            ' '
        } else {
            NBSP
        };
        let bar = format!("{NBSP}|{after}");
        let mut flags = vec![
            roman("["),
            bold("--confirm"),
            roman(&*bar),
            bold("--dry-run"),
            roman(&*bar),
        ];
        flags.extend(option_name(timeout));
        flags.push(roman("]"));
        add(flags);
    }
    if !line.is_empty() {
        roff.text(line);
    }
    roff.control("YS", []);
}

/// The global options of `wanderlan`, for the synopsis of its commands.
fn global_items(cli: &Command) -> Vec<Inline> {
    let mut line = Vec::new();
    for a in cli.get_arguments().filter(|a| a.is_global_set()) {
        if !line.is_empty() {
            line.push(roman(" "));
        }
        line.extend(item(a));
    }
    line
}

/// The arguments and options of a command, each with what it does (the
/// flags of the changes left out); on the top level with the global ones,
/// `--help` and `--version`.
fn options(roff: &mut Roff, cmd: &Command, top: bool) {
    let args: Vec<&Arg> = own(cmd, top).filter(|a| !is_change_flag(cmd, a)).collect();
    for a in args.iter().filter(|a| a.is_positional()) {
        entry(roff, a);
    }
    for a in args.iter().filter(|a| !a.is_positional()) {
        entry(roff, a);
    }
}

/// An argument or option: its name, what it does, its default, its
/// variable and its values.
fn entry(roff: &mut Roff, a: &Arg) {
    roff.control("TP", []);
    if a.is_positional() {
        roff.text(value(a));
    } else {
        let mut tag = Vec::new();
        if let Some(short) = a.get_short() {
            tag.push(bold(format!("-{short}")));
            if a.get_long().is_some() {
                tag.push(roman(", "));
            }
        }
        if a.get_long().is_some() {
            tag.extend(option_name(a));
        }
        roff.text(tag);
    }
    let help = a
        .get_long_help()
        .or_else(|| a.get_help())
        .map(ToString::to_string)
        .unwrap_or_default();
    paragraphs(roff, &help, "IP");
    let mut notes = Vec::new();
    if takes_value(a) && !a.get_default_values().is_empty() {
        let defaults: Vec<String> = a
            .get_default_values()
            .iter()
            .map(|v| v.to_string_lossy().into_owned())
            .collect();
        notes.extend([roman("Default: "), bold(defaults.join(", ")), roman(". ")]);
    }
    if let Some(env) = a.get_env() {
        notes.extend([
            roman("Also set by the environment variable "),
            bold(env.to_string_lossy()),
            roman(". "),
        ]);
    }
    let choices = choices(a);
    let described = choices.iter().any(|c| c.get_help().is_some());
    if takes_value(a) && choices.len() > 3 && !described {
        notes.push(roman("One of "));
        for (i, c) in choices.iter().enumerate() {
            if i > 0 {
                notes.push(roman(", "));
            }
            notes.push(bold(c.get_name()));
        }
        notes.push(roman(". "));
    }
    if let Some(Inline::Roman(last)) = notes.last_mut() {
        last.truncate(last.trim_end().len());
    }
    // (They go on with the last paragraph of the help.)
    if !notes.is_empty() {
        roff.text(notes);
    }
    if takes_value(a) && described {
        roff.control("RS", []);
        for c in &choices {
            roff.control("TP", []);
            roff.text([bold(c.get_name())]);
            let help = c.get_help().map(ToString::to_string).unwrap_or_default();
            paragraphs(roff, &help, "IP");
        }
        roff.control("RE", []);
    }
}

/// An argument in a synopsis: `[--uplink UPLINK]`, `SITE`, `[on|off]`.
fn item(a: &Arg) -> Vec<Inline> {
    let mut item = Vec::new();
    let optional = !a.is_required_set();
    if optional {
        item.push(roman("["));
    }
    if a.is_positional() {
        item.extend(value(a));
    } else {
        if let Some(short) = a.get_short() {
            item.push(bold(format!("-{short}")));
            if a.get_long().is_some() {
                item.push(roman("|"));
            }
        }
        if a.get_long().is_some() {
            item.extend(option_name(a));
        }
    }
    if optional {
        item.push(roman("]"));
    }
    if matches!(a.get_action(), ArgAction::Append) {
        item.push(roman("..."));
    }
    item
}

/// `--uplink UPLINK`, `--upnp on|off`, `--json`.
fn option_name(a: &Arg) -> Vec<Inline> {
    let mut name = vec![bold(format!("--{}", a.get_long().unwrap_or_default()))];
    if takes_value(a) {
        name.push(roman(NBSP.to_string()));
        name.extend(value(a));
    }
    name
}

/// The value of an argument: its choices where they are few and need no
/// words (`on|off`), else its name.
fn value(a: &Arg) -> Vec<Inline> {
    let choices = choices(a);
    if (1..=3).contains(&choices.len()) && choices.iter().all(|c| c.get_help().is_none()) {
        let mut value = Vec::new();
        for (i, c) in choices.iter().enumerate() {
            if i > 0 {
                value.push(roman("|"));
            }
            value.push(bold(c.get_name()));
        }
        return value;
    }
    let name = a
        .get_value_names()
        .and_then(|names| names.first())
        .map_or_else(|| a.get_id().as_str().to_uppercase(), ToString::to_string);
    vec![italic(name)]
}

fn choices(a: &Arg) -> Vec<PossibleValue> {
    if !takes_value(a) {
        return Vec::new();
    }
    a.get_possible_values()
        .into_iter()
        .filter(|v| !v.is_hide_set())
        .collect()
}

fn takes_value(a: &Arg) -> bool {
    a.get_action().takes_values()
}

/// The arguments of a command that the page shows with it: without the
/// global ones of `wanderlan` and `--help` below the top level.
fn own(cmd: &Command, top: bool) -> impl Iterator<Item = &Arg> {
    cmd.get_arguments().filter(move |a| {
        !a.is_hide_set()
            && (top || (!a.is_global_set() && !["help", "version"].contains(&a.get_id().as_str())))
    })
}

fn visible(cmd: &Command) -> impl Iterator<Item = &Command> {
    // (Without the help subcommand that clap adds.)
    cmd.get_subcommands()
        .filter(|c| !c.is_hide_set() && c.get_name() != "help")
}

/// Whether a command takes the flags of the changes.
fn takes_changes(cmd: &Command) -> bool {
    cmd.get_arguments().any(|a| a.get_id() == "dry_run")
}

/// Whether a command or one of its subcommands takes them.
fn changes_something(cmd: &Command) -> bool {
    takes_changes(cmd) || visible(cmd).any(changes_something)
}

fn is_change_flag(cmd: &Command, a: &Arg) -> bool {
    takes_changes(cmd) && CHANGE_FLAGS.contains(&a.get_id().as_str())
}

fn about(cmd: &Command) -> String {
    cmd.get_long_about()
        .or_else(|| cmd.get_about())
        .map(ToString::to_string)
        .unwrap_or_default()
}

/// The paragraphs of a help text, each a sentence; `next` starts every one
/// after the first (`PP`, or `IP` in the text of an option).
fn paragraphs(roff: &mut Roff, text: &str, next: &str) {
    let paragraphs = text.split("\n\n").map(str::trim).filter(|p| !p.is_empty());
    for (i, paragraph) in paragraphs.enumerate() {
        if i > 0 {
            roff.control(next, []);
        }
        roff.text(inline(&sentence(&paragraph.replace('\n', " "))));
    }
}

/// Clap takes the period off the first sentence of a doc comment.
fn sentence(text: &str) -> String {
    let mut text = text.to_string();
    if !text.ends_with(['.', '!', '?', ':']) {
        text.push('.');
    }
    text
}

/// Text with its `code` in bold.
fn inline(text: &str) -> Vec<Inline> {
    text.split('`')
        .enumerate()
        .filter(|(_, part)| !part.is_empty())
        .map(|(i, part)| if i % 2 == 1 { bold(part) } else { roman(part) })
        .collect()
}

/// The argument of a macro: hyphens as `\-` (the options stay what they
/// are, also where hyphens become dashes), quotes as `\(dq`.
fn arg(text: &str) -> String {
    text.replace('\\', "\\e")
        .replace('-', "\\-")
        .replace('"', "\\(dq")
}

/// CONFIGURATION after its fragment: every table and key of
/// `config-keys.toml`.
fn configuration() -> String {
    let doc: toml::Table =
        toml::from_str(&read("packaging/man/config-keys.toml")).expect("config-keys.toml");
    fn text<'a>(t: &'a toml::Value, key: &str) -> Option<&'a str> {
        t.get(key).and_then(toml::Value::as_str).map(str::trim)
    }
    let mut roff = Roff::new();
    for table in doc["table"].as_array().expect("[[table]]") {
        roff.control("SS", [&*arg(text(table, "name").expect("name"))]);
        paragraphs(&mut roff, text(table, "about").expect("about"), "PP");
        for key in table["key"].as_array().expect("[[table.key]]") {
            roff.control("TP", []);
            roff.text([
                bold(text(key, "key").expect("key")),
                roman(" = "),
                italic(text(key, "type").expect("type")),
            ]);
            let mut meaning = inline(&sentence(text(key, "meaning").expect("meaning")));
            if let Some(default) = text(key, "default") {
                meaning.extend([roman(" Default: "), bold(default), roman(".")]);
            }
            roff.text(meaning);
        }
    }
    roff.to_roff()
}

/// The page in ASCII: a space that is never a break as `\ `, every other
/// character beyond ASCII as `\[u…]` (man-db reads the page in the
/// encoding of the locale).
fn ascii(page: &str) -> String {
    let mut out = String::with_capacity(page.len());
    for c in page.chars() {
        match c {
            NBSP => out.push_str("\\ "),
            c if c.is_ascii() => out.push(c),
            c => {
                let _ = write!(out, "\\[u{:04X}]", u32::from(c));
            }
        }
    }
    out
}

#[test]
fn the_manual_and_the_completions_are_generated() {
    let regenerate = std::env::var("WANDERLAN_REGENERATE").is_ok_and(|v| v == "1");
    let mut stale = Vec::new();
    for (path, text) in generated() {
        let file = root().join(path);
        if regenerate {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir).expect("the directory of a generated file");
            }
            std::fs::write(&file, &text).unwrap_or_else(|e| panic!("{path}: {e}"));
        } else if std::fs::read_to_string(&file).ok().as_deref() != Some(text.as_str()) {
            stale.push(path);
        }
    }
    assert!(
        stale.is_empty(),
        "{stale:?} are not what the command line, packaging/man/config-keys.toml and the \
         fragments in packaging/man/ make; generate them anew: {REGENERATE}"
    );
}

/// Every command, subcommand and option of both programs is in the page,
/// each option in the part of its command, every section too, and the page
/// is plain roff that man reads.
#[test]
fn the_manual_names_every_command_and_option() {
    /// The part of the page after the line `heading`, up to the next
    /// heading.
    fn part<'a>(page: &'a str, heading: &str) -> Option<&'a str> {
        let start = page.find(&format!("\n{heading}\n"))? + heading.len() + 2;
        let rest = &page[start..];
        let end = [rest.find("\n.SS "), rest.find("\n.SH ")]
            .into_iter()
            .flatten()
            .min();
        Some(&rest[..end.unwrap_or(rest.len())])
    }
    /// The options of `cmd` in `text` (the part of its command), its
    /// subcommands in parts of their own.
    fn walk(cmd: &Command, path: &str, text: &str, page: &str, missing: &mut Vec<String>) {
        for a in cmd.get_arguments().filter(|a| !a.is_hide_set()) {
            if let Some(long) = a.get_long()
                && !text.contains(&format!("\\fB{}", arg(&format!("--{long}"))))
            {
                missing.push(format!("{path} --{long}"));
            }
        }
        for sub in visible(cmd) {
            let path = format!("{path} {}", sub.get_name());
            match part(page, &format!(".SS \"{}\"", arg(&path))) {
                Some(own) => walk(sub, &path, own, page, missing),
                None => missing.push(path),
            }
        }
    }
    let page = page();
    let mut missing = Vec::new();
    let options = part(&page, ".SH OPTIONS").expect("OPTIONS");
    walk(&Args::command(), "wanderlan", options, &page, &mut missing);
    let options = part(&page, ".SS \"Options of wanderland\"").expect("options of wanderland");
    walk(
        &daemon::Args::command(),
        "wanderland",
        options,
        &page,
        &mut missing,
    );
    for section in ["NAME", "SYNOPSIS", "DESCRIPTION", "OPTIONS", "COMMANDS"]
        .into_iter()
        .chain(SECTIONS.map(|(section, _)| section))
    {
        if !page.contains(&format!("\n.SH {}\n", arg(section))) {
            missing.push(format!("section {section}"));
        }
    }
    assert!(missing.is_empty(), "the manual lacks {missing:#?}");
    // Only the macros of man(7) that man-db's groff knows, no empty line, no
    // text line that starts with a space or a control character.
    let known = [
        "\\\"", "TH", "SH", "SS", "PP", "TP", "IP", "RS", "RE", "SY", "YS", "EX", "EE", "B", "I",
        "BR", "BI", "IR", "RB", "br", "sp", "nr", "ds",
    ];
    for (n, line) in page.lines().enumerate() {
        let wrong = match line.strip_prefix('.') {
            Some(control) => !known.contains(&control.split(' ').next().unwrap_or_default()),
            None => line.is_empty() || line.starts_with([' ', '\'']),
        };
        assert!(!wrong, "line {} of the manual: {line:?}", n + 1);
    }
}
