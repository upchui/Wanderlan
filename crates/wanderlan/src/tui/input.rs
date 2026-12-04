//! Single-line text input used by forms, the setup wizard and filters.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// What a key did to a [`TextInput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The key is not an editing key.
    Ignored,
    /// Only the cursor moved.
    Moved,
    /// The text changed.
    Edited,
}

/// A single line of editable text with a cursor (counted in characters).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextInput {
    value: String,
    cursor: usize,
}

impl TextInput {
    /// Creates an input with the cursor at the end of the text.
    pub fn new(value: impl Into<String>) -> Self {
        let value = value.into();
        let cursor = value.chars().count();
        Self { value, cursor }
    }

    /// The current text.
    pub fn value(&self) -> &str {
        &self.value
    }

    /// Replaces the text and moves the cursor to the end.
    pub fn set(&mut self, value: impl Into<String>) {
        *self = Self::new(value);
    }

    fn byte_index(&self, chars: usize) -> usize {
        self.value
            .char_indices()
            .nth(chars)
            .map_or(self.value.len(), |(i, _)| i)
    }

    fn len(&self) -> usize {
        self.value.chars().count()
    }

    /// Applies an editing key.
    pub fn handle(&mut self, key: &KeyEvent) -> Outcome {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('u') if ctrl => {
                let end = self.byte_index(self.cursor);
                self.value.replace_range(..end, "");
                self.cursor = 0;
                Outcome::Edited
            }
            KeyCode::Char('a') if ctrl => {
                self.cursor = 0;
                Outcome::Moved
            }
            KeyCode::Char('e') if ctrl => {
                self.cursor = self.len();
                Outcome::Moved
            }
            // The text after the cursor.
            KeyCode::Char('k') if ctrl => {
                let at = self.byte_index(self.cursor);
                self.value.truncate(at);
                Outcome::Edited
            }
            // The word before the cursor (up to a space or a comma), with
            // the spaces and commas after it: "10.0.0.0/8, 203.0.113.7"
            // loses the last entry, then "10.0.0.0/8, " the first.
            KeyCode::Char('w') if ctrl => {
                let before: Vec<char> = self.value.chars().take(self.cursor).collect();
                let mut start = before.len();
                while start > 0 && matches!(before[start - 1], ' ' | ',') {
                    start -= 1;
                }
                while start > 0 && !matches!(before[start - 1], ' ' | ',') {
                    start -= 1;
                }
                let (from, to) = (self.byte_index(start), self.byte_index(self.cursor));
                self.value.replace_range(from..to, "");
                self.cursor = start;
                Outcome::Edited
            }
            KeyCode::Char(c) if !ctrl && !alt => {
                let at = self.byte_index(self.cursor);
                self.value.insert(at, c);
                self.cursor += 1;
                Outcome::Edited
            }
            KeyCode::Backspace if self.cursor > 0 => {
                let at = self.byte_index(self.cursor - 1);
                self.value.remove(at);
                self.cursor -= 1;
                Outcome::Edited
            }
            KeyCode::Delete if self.cursor < self.len() => {
                let at = self.byte_index(self.cursor);
                self.value.remove(at);
                Outcome::Edited
            }
            KeyCode::Backspace | KeyCode::Delete => Outcome::Moved,
            KeyCode::Left => {
                self.cursor = self.cursor.saturating_sub(1);
                Outcome::Moved
            }
            KeyCode::Right => {
                self.cursor = (self.cursor + 1).min(self.len());
                Outcome::Moved
            }
            KeyCode::Home => {
                self.cursor = 0;
                Outcome::Moved
            }
            KeyCode::End => {
                self.cursor = self.len();
                Outcome::Moved
            }
            _ => Outcome::Ignored,
        }
    }

    /// The part of the text to show in a field `width` characters wide, and
    /// the cursor column within it. Long texts scroll so the cursor stays
    /// visible.
    pub fn window(&self, width: usize) -> (String, usize) {
        let width = width.max(1);
        let start = (self.cursor + 1).saturating_sub(width);
        let text: String = self.value.chars().skip(start).take(width).collect();
        (text, self.cursor - start)
    }
}

/// The most a paste puts into a field.
const PASTE_MAX: usize = 1000;

/// Pasted text for a field of one line: its lines trimmed and joined by
/// ", " (the lists of every field take that; a trailing newline does not
/// press Enter), control characters (escape sequences, tabs) as spaces, at
/// most [`PASTE_MAX`] characters.
pub fn paste_text(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(PASTE_MAX)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_paste_is_one_line_without_control_characters() {
        assert_eq!(
            paste_text("198.51.100.0/24\r\n 203.0.113.7\n\n"),
            "198.51.100.0/24, 203.0.113.7"
        );
        assert_eq!(paste_text("a\u{1b}[31mb\tc"), "a [31mb c");
    }

    #[test]
    fn ctrl_w_and_ctrl_k_delete_a_word_and_the_rest() {
        let ctrl = |c| KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL);
        let mut input = TextInput::new("10.0.0.0/8, 203.0.113.7");
        input.handle(&ctrl('w'));
        assert_eq!(input.value(), "10.0.0.0/8, ");
        input.handle(&ctrl('w'));
        assert_eq!(input.value(), "");
        // Only before the cursor.
        let mut input = TextInput::new("10,20 30");
        input.handle(&key(KeyCode::Left));
        input.handle(&key(KeyCode::Left));
        input.handle(&key(KeyCode::Left));
        input.handle(&ctrl('w'));
        assert_eq!(input.value(), "10, 30");
        let mut input = TextInput::new("native,10-50");
        input.handle(&key(KeyCode::Home));
        input.handle(&key(KeyCode::Right));
        input.handle(&ctrl('k'));
        assert_eq!(input.value(), "n");
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn edits_at_the_cursor() {
        let mut input = TextInput::new("hoe");
        assert_eq!(input.handle(&key(KeyCode::Left)), Outcome::Moved);
        assert_eq!(input.handle(&key(KeyCode::Char('m'))), Outcome::Edited);
        assert_eq!(input.value(), "home");
        assert_eq!(input.window(10).1, 3);
        input.handle(&key(KeyCode::Home));
        input.handle(&key(KeyCode::Delete));
        assert_eq!(input.value(), "ome");
        input.handle(&key(KeyCode::End));
        input.handle(&key(KeyCode::Backspace));
        assert_eq!(input.value(), "om");
        assert_eq!(input.handle(&key(KeyCode::F(1))), Outcome::Ignored);
    }

    #[test]
    fn ctrl_u_clears_before_cursor() {
        let mut input = TextInput::new("10-50");
        input.handle(&key(KeyCode::Left));
        input.handle(&KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(input.value(), "0");
        assert_eq!(input.window(10).1, 0);
    }

    #[test]
    fn window_keeps_cursor_visible() {
        let input = TextInput::new("abcdefghij");
        assert_eq!(input.window(4), ("hij".to_string(), 3));
        let short = TextInput::new("ab");
        assert_eq!(short.window(10), ("ab".to_string(), 2));
    }
}
