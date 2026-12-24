//! How deep a text nests, found before toml reads it.
//!
//! toml goes through the levels of a text recursively. It stops arrays and
//! inline tables at 80 levels and a key at 80 parts, each on its own, but
//! not what they make together: inline tables that each hold a long dotted
//! key nest thousands of levels in a few KiB, more than the stack of a
//! thread holds.

use toml_parser::decoder::Encoding;
use toml_parser::parser::EventReceiver;
use toml_parser::{ErrorSink, Source, Span};

/// The deepest a text may nest. The files of wanderlan take five levels
/// (`[site.hq]` with `forward = [{ port = 80 }]`).
pub(super) const MAX_DEPTH: usize = 32;

/// How deep `text` nests: each part of a key, in a table header or before
/// `=`, is a level, and so is each array and each table in an array. An
/// array or inline table deeper than [`MAX_DEPTH`] is not entered.
pub(super) fn nesting(text: &str) -> usize {
    let tokens = Source::new(text).lex().into_vec();
    let mut depth = Depth::default();
    toml_parser::parser::parse_document(&tokens, &mut depth, &mut ());
    depth.deepest
}

#[derive(Debug, Default)]
struct Depth {
    /// The level of the table of the last header.
    table: usize,
    /// The levels of the open arrays and inline tables.
    open: Vec<usize>,
    /// The parts of the key so far.
    key: usize,
    /// The level of the value after `=`, until it opens or is a scalar.
    value: Option<usize>,
    deepest: usize,
}

impl Depth {
    /// The level of the table or array the keys and values are in.
    fn here(&self) -> usize {
        self.open.last().copied().unwrap_or(self.table)
    }

    /// Notes `level`; false where it is too deep.
    fn reach(&mut self, level: usize) -> bool {
        self.deepest = self.deepest.max(level);
        level <= MAX_DEPTH
    }

    /// An array or inline table opens: the value of a key, or an element of
    /// an array.
    fn enter(&mut self) -> bool {
        let level = self.value.take().unwrap_or_else(|| self.here() + 1);
        self.open.push(level);
        self.reach(level)
    }

    /// A table header opens: its key counts from the top.
    fn header(&mut self) {
        self.table = 0;
        self.open.clear();
        self.key = 0;
        self.value = None;
    }
}

impl EventReceiver for Depth {
    fn std_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.header();
    }
    fn std_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.table = std::mem::take(&mut self.key);
    }
    fn array_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.header();
    }
    fn array_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        // (The array, then the table in it.)
        self.table = std::mem::take(&mut self.key) + 1;
    }
    fn inline_table_open(&mut self, _: Span, _: &mut dyn ErrorSink) -> bool {
        self.enter()
    }
    fn inline_table_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.open.pop();
    }
    fn array_open(&mut self, _: Span, _: &mut dyn ErrorSink) -> bool {
        self.enter()
    }
    fn array_close(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.open.pop();
    }
    fn simple_key(&mut self, _: Span, _: Option<Encoding>, _: &mut dyn ErrorSink) {
        self.key += 1;
        let level = self.here() + self.key;
        self.reach(level);
    }
    fn key_val_sep(&mut self, _: Span, _: &mut dyn ErrorSink) {
        self.value = Some(self.here() + std::mem::take(&mut self.key));
    }
    fn scalar(&mut self, _: Span, _: Option<Encoding>, _: &mut dyn ErrorSink) {
        self.value = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_part_of_a_key_and_each_array_is_a_level() {
        assert_eq!(nesting(""), 0);
        assert_eq!(nesting("a = 1\n"), 1);
        assert_eq!(nesting("a.b.c = 1\n"), 3);
        assert_eq!(nesting("[x.y]\nz = [{ w = 1 }]\n"), 5);
        assert_eq!(nesting("[[site]]\nname = \"hq\"\n"), 3);
        assert_eq!(nesting("a = [[1], { b.c = [2] }]\nd = 1\n"), 4);
        // (A dot in a quoted key or in a string is no level.)
        assert_eq!(nesting("\"a.b\" = \"c.d\"\n"), 1);
        // The levels of the header and of the key add up.
        assert_eq!(nesting("[a.b]\nc.d = { e.f = 1 }\n"), 6);
        assert_eq!(nesting("[a.b]\n[c]\nd = 1\n"), 2);
    }

    #[test]
    fn what_is_too_deep_is_not_entered() {
        let deep = |n: usize| format!("a = {}{}\n", "[".repeat(n), "]".repeat(n));
        assert_eq!(nesting(&deep(MAX_DEPTH)), MAX_DEPTH);
        assert_eq!(nesting(&deep(100_000)), MAX_DEPTH + 1);
        let tables = format!("a = {}1{}\n", "{ b.c = ".repeat(100), "}".repeat(100));
        assert_eq!(nesting(&tables), MAX_DEPTH + 1);
    }
}
