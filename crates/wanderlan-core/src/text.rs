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

/// Whether a character goes to a terminal as it is: no control character
/// (Cc), bidi control (`Bidi_Control`: they reorder the rest of the line),
/// line or paragraph separator, or invisible format character
/// (`et\u{200b}h0` looks like `eth0`): zero width space and (non-)joiner,
/// all of U+2060–206F (word joiner, invisible operators, deprecated format
/// characters), byte order mark, tag characters.
pub fn shown_as_is(c: char) -> bool {
    !c.is_control()
        && !matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// `c` where it goes to a terminal as it is ([`shown_as_is`]), else `?`.
pub fn shown(c: char) -> char {
    if shown_as_is(c) { c } else { '?' }
}

/// `text` on one line, each character as [`shown`] gives it; a line break
/// or a tab is a space.
pub fn line(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            c => shown(c),
        })
        .collect()
}

/// `text` with its lines and tabs, each other character as [`shown`] gives
/// it.
pub fn lines(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\n' | '\t' => c,
            c => shown(c),
        })
        .collect()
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
        let next = "\u{200a}\u{2010}\u{2027}\u{202f}\u{205f}\u{2070}\u{e0080}";
        assert!(next.chars().all(shown_as_is));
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
