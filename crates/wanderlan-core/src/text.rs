//! Text from elsewhere that goes to a terminal: what a client reports of
//! its breakouts, the names devices give in their DHCP requests, the
//! version a peer says it runs. Nothing of it may move the cursor, reorder
//! or break the line, or hide in what looks like something else.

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
}
