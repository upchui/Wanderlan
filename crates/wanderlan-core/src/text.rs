//! Text from elsewhere that goes to a terminal: what a client reports of
//! its breakouts, why another site refuses a change, the names devices give
//! in their DHCP requests, the version a peer says it runs. Nothing of it
//! may move the cursor, reorder or break the line, or hide in what looks
//! like something else.
//!
//! Nobody has to think of it where a text goes: an event (`wanderland`'s
//! `events`), every answer of the daemon (`api_server`) and what the
//! commands print (`wanderlan`'s `terminal`) pass through here at the one
//! place each of them goes through.

use serde_json::Value;

mod emoji;

/// Characters of an event at most, after [`line`]; more is cut ([`cut`]).
pub const EVENT_CHARS: usize = 2048;

/// Bytes of a reason at most why another site refuses something; more is
/// cut ([`cut_bytes`]).
pub const REASON_BYTES: usize = 1024;

/// Whether a character goes to a terminal as it is: no control character
/// (Cc), line or paragraph separator, format character (Cf: a bidi control
/// reorders the rest of the line, `et\u{200b}h0` looks like `eth0`) or other
/// default ignorable code point (`Default_Ignorable_Code_Point`, shown as
/// nothing: variation selectors, Hangul fillers, the tags and what Unicode
/// keeps free next to them), as of Unicode 17.
pub fn shown_as_is(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{600}'..='\u{605}'
                | '\u{61c}'
                | '\u{6dd}'
                | '\u{70f}'
                | '\u{890}'..='\u{891}'
                | '\u{8e2}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// `c` where it goes to a terminal as it is ([`shown_as_is`]), else `?`.
pub fn shown(c: char) -> char {
    if shown_as_is(c) { c } else { '?' }
}

/// `text` on one line, each character as [`shown`] gives it; a line break
/// or a tab is a space.
pub fn line(text: &str) -> String {
    showing(text, |c| match c {
        '\n' | '\r' | '\t' => ' ',
        c => shown(c),
    })
}

/// `text` with its lines and tabs, each other character as [`shown`] gives
/// it.
pub fn lines(text: &str) -> String {
    showing(text, |c| match c {
        '\n' | '\t' => c,
        c => shown(c),
    })
}

/// `text` with each character as `each` makes it, but for the variation
/// selectors and zero width joiners within an emoji sequence: the text
/// (VS15) or emoji style (VS16) of an emoji or a keycap, and the joiner
/// between two emoji (`\u{1f469}\u{200d}\u{1f4bb}` is one).
fn showing(text: &str, each: impl Fn(char) -> char) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    // The character before, as it went out.
    let mut before = None;
    while let Some(c) = chars.next() {
        let next = chars.peek().copied();
        let within = match c {
            '\u{fe0e}' | '\u{fe0f}' => {
                before.is_some_and(pictographic)
                    || (before.is_some_and(|b: char| matches!(b, '0'..='9' | '#' | '*'))
                        && next == Some('\u{20e3}'))
            }
            // After an emoji, its style or its skin tone.
            '\u{200d}' => {
                before.is_some_and(|b| {
                    pictographic(b) || matches!(b, '\u{fe0f}' | '\u{1f3fb}'..='\u{1f3ff}')
                }) && next.is_some_and(pictographic)
            }
            _ => false,
        };
        let shown = if within { c } else { each(c) };
        out.push(shown);
        before = Some(shown);
    }
    out
}

/// Whether `c` is an emoji (`Extended_Pictographic`).
fn pictographic(c: char) -> bool {
    emoji::PICTOGRAPHIC
        .binary_search_by(|&(first, last)| {
            if last < c {
                std::cmp::Ordering::Less
            } else if first > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// `text` with `max` characters at most: a longer one is cut, and `…`
/// takes the place of the last character kept (where there is room for
/// it). The cut leaves no joiner or variation selector without the emoji
/// it belongs to.
pub fn cut(text: &str, max: usize) -> String {
    if text.chars().nth(max).is_none() {
        return text.to_string();
    }
    let Some(room) = max.checked_sub(1) else {
        return String::new();
    };
    let end = text
        .char_indices()
        .nth(room)
        .map_or(text.len(), |(at, _)| at);
    format!("{}\u{2026}", whole(&text[..end]))
}

/// `text` with `max` bytes at most, cut at a character as [`cut`] does;
/// below the bytes of `…`, without it.
pub fn cut_bytes(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let ellipsis = '\u{2026}'.len_utf8();
    if max < ellipsis {
        return whole(&text[..text.floor_char_boundary(max)]).to_string();
    }
    let end = text.floor_char_boundary(max - ellipsis);
    format!("{}\u{2026}", whole(&text[..end]))
}

/// `kept`, the start of a text, without a joiner or variation selector at
/// its end that the rest of the text would have given a meaning: an emoji
/// after a joiner, a keycap mark after a variation selector.
fn whole(kept: &str) -> &str {
    let mut kept = kept;
    while let Some(last) = kept.chars().next_back() {
        let before = &kept[..kept.len() - last.len_utf8()];
        let dangling = match last {
            '\u{200d}' => true,
            '\u{fe0e}' | '\u{fe0f}' => !before.chars().next_back().is_some_and(pictographic),
            _ => false,
        };
        if !dangling {
            break;
        }
        kept = before;
    }
    kept
}

/// What another site said (why it refuses, say) as a log line or a
/// message takes it: on one line ([`line`]), [`REASON_BYTES`] at most.
pub fn said(text: &str) -> String {
    cut_bytes(&line(text), REASON_BYTES)
}

/// Puts every text in `value` through `clean_text`, wherever it is (also
/// the keys: some are names).
pub fn clean(value: &mut Value, clean_text: &impl Fn(&str) -> String) {
    match value {
        Value::String(text) => *text = clean_text(text),
        Value::Array(values) => values.iter_mut().for_each(|v| clean(v, clean_text)),
        Value::Object(fields) => {
            *fields = std::mem::take(fields)
                .into_iter()
                .map(|(key, mut v)| {
                    clean(&mut v, clean_text);
                    (clean_text(&key), v)
                })
                .collect();
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_is_seen_goes_to_the_terminal_as_it_is() {
        // No escape sequences, nothing that reorders the line or breaks it.
        let line: String = "\x1b[2Je\u{202e}t\u{2067}h\u{200f}0\u{2028}ü"
            .chars()
            .map(shown)
            .collect();
        assert_eq!(line, "?[2Je?t?h?0?ü");
        // Nothing invisible either (`et\u{200b}h0` looks like `eth0`), to
        // the edges of what is replaced; the characters next to it stay.
        let hidden = "\u{061c}\u{200b}\u{200d}\u{200e}\u{2029}\u{2060}\u{2064}\u{2065}\u{206a}\u{206f}\u{feff}\u{e0000}\u{e007f}";
        assert!(!hidden.chars().any(shown_as_is));
        let next = "\u{200a}\u{2010}\u{2027}\u{202f}\u{205f}\u{2070}\u{e1000}";
        assert!(next.chars().all(shown_as_is));
    }

    /// Format characters (Cf) and the other default ignorable code points
    /// (shown as nothing) are not shown either, but a variation selector
    /// or a zero width joiner within an emoji sequence is.
    #[test]
    fn ignorable_characters_are_shown_only_where_they_make_an_emoji() {
        // Soft hyphen, Arabic number sign, Mongolian vowel separator,
        // Hangul filler, variation selector 1, interlinear annotation,
        // shorthand format, language tag, variation selector 17.
        let hidden = "a\u{ad}\u{600}\u{180e}\u{3164}\u{fe00}\u{fff9}\u{1bca0}\u{e0001}\u{e0100}b";
        assert_eq!(line(hidden), "a?????????b");
        assert_eq!(lines(hidden), "a?????????b");
        // A heart in emoji style, a woman and a laptop joined, with a skin
        // tone, a rainbow flag, a keycap.
        let emoji = "\u{2764}\u{fe0f} \u{1f469}\u{200d}\u{1f4bb} \u{1f469}\u{1f3fd}\u{200d}\u{1f4bb} \u{1f3f3}\u{fe0f}\u{200d}\u{1f308} 1\u{fe0f}\u{20e3}";
        assert_eq!(line(emoji), emoji);
        assert_eq!(lines(emoji), emoji);
        // Elsewhere they join or change what is no emoji.
        let rogue = "e\u{200d}th0 e\u{fe0f}th0 \u{1f469}\u{200d}x \u{200d}\u{1f4bb} \u{2764}\u{fe0f}\u{fe0f} \u{2764}\u{fe00}";
        assert_eq!(
            line(rogue),
            "e?th0 e?th0 \u{1f469}?x ?\u{1f4bb} \u{2764}\u{fe0f}? \u{2764}?"
        );
    }

    /// A text is cut at a character, never within one, and only where it
    /// is longer than allowed.
    #[test]
    fn a_long_text_is_cut_at_a_character() {
        assert_eq!(cut("abc", 3), "abc");
        assert_eq!(cut("abcd", 3), "ab\u{2026}");
        assert_eq!(cut("\u{fc}\u{fc}\u{fc}\u{fc}", 3), "\u{fc}\u{fc}\u{2026}");
        assert_eq!(cut_bytes("abc", 3), "abc");
        // Three bytes of the four of the emoji would be no character.
        let cut = cut_bytes("ab\u{1f600}cdefgh", 9);
        assert_eq!(cut, "ab\u{1f600}\u{2026}");
        let cut = cut_bytes("abc\u{1f600}defgh", 9);
        assert_eq!(cut, "abc\u{2026}");
        assert!(cut.len() <= 9);
    }

    /// A text cut after `line` ends in no joiner or variation selector
    /// that `line` would not keep there: the event a daemon keeps reads
    /// the same once the API cleans it again.
    #[test]
    fn a_cut_leaves_no_joiner_without_its_emoji() {
        let woman_laptop = "\u{1f469}\u{200d}\u{1f4bb}";
        // The joiner is the last character kept before the cut.
        let text = format!("{}{woman_laptop}y", "x".repeat(EVENT_CHARS - 3));
        let event = cut(&line(&text), EVENT_CHARS);
        assert_eq!(line(&event), event);
        assert!(event.chars().count() <= EVENT_CHARS);
    }

    /// A keycap cut before its enclosing mark keeps no variation selector.
    #[test]
    fn a_cut_keycap_keeps_no_variation_selector() {
        let text = format!("{}1\u{fe0f}\u{20e3}y", "x".repeat(EVENT_CHARS - 3));
        let event = cut(&line(&text), EVENT_CHARS);
        assert_eq!(line(&event), event);
    }

    /// The limits hold also below the size of the ellipsis: a cut to no
    /// character is empty, a cut to fewer bytes than it takes has none.
    #[test]
    fn a_cut_holds_every_limit() {
        assert_eq!(cut("abc", 0), "");
        assert_eq!(cut("abc", 1), "\u{2026}");
        let text = "\u{30d7}a\u{1f469}\u{200d}\u{1f4bb}e\u{301}\u{1f1e6}\u{1f1f9}\u{fc}";
        for max in 0..=text.len() + 1 {
            let out = cut_bytes(text, max);
            assert!(out.len() <= max, "{max}: {out:?}");
            assert!(
                text.starts_with(out.trim_end_matches('\u{2026}')),
                "{max}: {out:?}"
            );
        }
    }

    /// The table of emoji is in order and its ranges do not overlap (the
    /// binary search needs it).
    #[test]
    fn the_emoji_table_is_in_order() {
        for pair in emoji::PICTOGRAPHIC.windows(2) {
            assert!(pair[0].0 <= pair[0].1 && pair[0].1 < pair[1].0, "{pair:?}");
        }
    }

    #[test]
    fn a_text_of_one_line_or_of_several() {
        let text = "a\x1b[2J\tü\r\n\u{202e}b → 5 µs\n";
        assert_eq!(line(text), "a?[2J ü  ?b → 5 µs ");
        assert_eq!(lines(text), "a?[2J\tü?\n?b → 5 µs\n");
        let mut value =
            serde_json::json!({"a\u{7}": ["\u{1b}", {"b": "\u{9b}ü"}], "n": [1, 2.5, true, null]});
        clean(&mut value, &line);
        assert_eq!(
            value,
            serde_json::json!({"a?": ["?", {"b": "?ü"}], "n": [1, 2.5, true, null]})
        );
    }
}
