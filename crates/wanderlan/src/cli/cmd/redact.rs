//! Takes out of a text what looks like a secret of wanderlan (for
//! `wanderlan support`): the last line of defence where something wrote one
//! where none belongs.
//!
//! * A key: what reads as one (44 characters of base64) and is not the
//!   identity, a public key, of a site of the network.
//! * An invitation code as it is shown (`K7F3Q-9QX2M`); its start alone,
//!   as the daemon logs it, stays.
//! * What a text calls a passphrase, a private key and the like
//!   ([`LABELS`]).
//!
//! What only looks a bit like that stays (fingerprints, ranges of ports,
//! names): the archive is there to find faults.

use std::collections::BTreeSet;

use wanderlan_core::identity::SiteId;

/// What a secret is called in a text, before `=` or `:` and the secret
/// (lower case).
const LABELS: [&str; 7] = [
    "passphrase",
    "password",
    "secret",
    "private key",
    "private_key",
    "preshared key",
    "psk",
];
/// What takes the place of a secret.
const REMOVED: &str = "(removed: a secret?)";

/// `text` without what looks like a secret; `None`: there is nothing like
/// it. `sites` are the identities of the sites of the network.
pub(super) fn redact(text: &str, sites: &BTreeSet<String>) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        redact_words(&without_labelled(line), sites, &mut out);
    }
    (out != text).then_some(out)
}

/// `line` without what follows one of the [`LABELS`], up to the next
/// quotation mark or the end of the line.
fn without_labelled(line: &str) -> String {
    let mut out = line.to_string();
    for label in LABELS {
        let mut from = 0;
        // (Lower case in ASCII only: every character stays where it is.)
        while let Some(at) = out[from..].to_ascii_lowercase().find(label) {
            from += at + label.len();
            let rest = &out[from..];
            let Some(value) = rest
                .trim_start_matches(['"', '\'', '\\', ' '])
                .strip_prefix(['=', ':'])
            else {
                continue;
            };
            let value = value.trim_start_matches(['"', '\'', '\\', ' ']);
            let start = out.len() - value.len();
            let len = value.find(['"', '\\', '\n']).unwrap_or(value.len());
            if len > 0 {
                out.replace_range(start..start + len, REMOVED);
            }
            from = start;
        }
    }
    out
}

/// Adds `line` to `out` without the words in it that are secrets.
fn redact_words(line: &str, sites: &BTreeSet<String>, out: &mut String) {
    let of_word = |c: char| c.is_ascii_alphanumeric() || "+/=-".contains(c);
    let mut rest = line;
    while let Some(start) = rest.find(of_word) {
        let (before, word) = rest.split_at(start);
        let end = word.find(|c| !of_word(c)).unwrap_or(word.len());
        let (word, after) = word.split_at(end);
        // `name=value` (the `=` at the end of a key belongs to it).
        let name = word.trim_end_matches('=').rfind('=').map_or(0, |at| at + 1);
        let (name, value) = word.split_at(name);
        out.push_str(before);
        out.push_str(name);
        let key = value.parse::<SiteId>().is_ok() && !sites.contains(value);
        out.push_str(if key || is_code(value) {
            REMOVED
        } else {
            value
        });
        rest = after;
    }
    out.push_str(rest);
}

/// True for an invitation code as it is shown. Ten digits are none (they
/// are a range of ports; one code in 100 000 has no letter).
fn is_code(word: &str) -> bool {
    let of_code = |part: &str| {
        part.len() == 5
            && part
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase() && !b"ILOU".contains(&b))
    };
    word.split_once('-')
        .is_some_and(|(a, b)| of_code(a) && of_code(b))
        && word.bytes().any(|b| b.is_ascii_uppercase())
}
