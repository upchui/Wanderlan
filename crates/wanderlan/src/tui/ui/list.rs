//! Lists that keep their scroll position between frames and show a
//! scrollbar when they hold more rows than fit.

use std::cell::Cell;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Scrollbar, ScrollbarOrientation, ScrollbarState, Table, TableState};
use unicode_width::UnicodeWidthStr as _;

use crate::tui::format::fitting;

/// Scroll position of one list, kept from frame to frame (the frame only
/// reads the [`App`](crate::tui::app::App), hence `Cell`).
#[derive(Debug, Clone, Default)]
pub struct Scroll {
    offset: Cell<usize>,
    page: Cell<usize>,
    /// Where the rows were drawn (for the mouse).
    rows: Cell<Rect>,
}

impl Scroll {
    /// Rows the last frame showed (at least 1): the step of PgUp/PgDn.
    pub fn page(&self) -> usize {
        self.page.get().max(1)
    }

    /// The row (of all rows) at a screen position, if the last frame drew
    /// one there.
    pub fn row_at(&self, column: u16, row: u16) -> Option<usize> {
        let rows = self.rows.get();
        let inside = column >= rows.x
            && column < rows.x + rows.width
            && row >= rows.y
            && row < rows.y + rows.height;
        inside.then(|| self.offset.get() + usize::from(row - rows.y))
    }

    /// Scrolls by `rows` (negative: up); the next frame keeps it within the
    /// list.
    pub fn scroll_by(&self, rows: isize) {
        let offset = self.offset.get();
        self.offset.set(if rows < 0 {
            offset.saturating_sub(rows.unsigned_abs())
        } else {
            offset.saturating_add(rows.unsigned_abs())
        });
    }

    /// True if the last frame drew the list under this position.
    pub fn contains(&self, column: u16, row: u16) -> bool {
        self.row_at(column, row).is_some()
    }
}

/// What surrounds the rows of a list.
#[derive(Debug, Clone, Copy)]
pub struct Chrome {
    /// A border around it.
    pub bordered: bool,
    /// A header row above the rows.
    pub header: bool,
}

/// A bordered table with a header, the usual case.
pub const BOXED: Chrome = Chrome {
    bordered: true,
    header: true,
};

/// Draws `table` with the remembered scroll position, `selected`
/// highlighted, and a scrollbar on the right if `total` rows do not fit.
pub fn show(
    frame: &mut Frame,
    table: Table<'_>,
    area: Rect,
    scroll: &Scroll,
    selected: Option<usize>,
    total: usize,
    chrome: Chrome,
) {
    let border = u16::from(chrome.bordered);
    let top = border + u16::from(chrome.header);
    let visible = usize::from(area.height.saturating_sub(top + border));
    let mut state = TableState::default()
        .with_offset(scroll.offset.get().min(total.saturating_sub(visible)))
        .with_selected(selected);
    frame.render_stateful_widget(table, area, &mut state);
    scroll.offset.set(state.offset());
    scroll.page.set(visible);
    let shown = total.saturating_sub(state.offset()).min(visible);
    scroll.rows.set(Rect {
        x: area.x + border,
        y: area.y + top,
        width: area.width.saturating_sub(2 * border),
        height: u16::try_from(shown).unwrap_or_default(),
    });
    scrollbar(frame, area, top, border, total, state.offset(), visible);
}

/// A scrollbar on the right edge of `area` (inside its border rows) if
/// `total` lines do not fit into `visible`.
pub fn scrollbar(
    frame: &mut Frame,
    area: Rect,
    top: u16,
    bottom: u16,
    total: usize,
    offset: usize,
    visible: usize,
) {
    if total <= visible || visible == 0 {
        return;
    }
    let track = Rect {
        y: area.y + top,
        height: area.height.saturating_sub(top + bottom),
        ..area
    };
    let mut state = ScrollbarState::new(total.saturating_sub(visible) + 1)
        .position(offset)
        .viewport_content_length(visible);
    frame.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(None)
            .end_symbol(None),
        track,
        &mut state,
    );
}

/// Column widths for a table whose rows are `width` columns wide: every
/// column as wide as its header and its widest cell on the terminal (a
/// wide character takes two), at most its `max`; column `flex` gets what
/// is left (at least its header). Columns are one apart.
pub fn fit_widths(
    width: u16,
    headers: &[&str],
    rows: &[Vec<String>],
    max: &[usize],
    flex: usize,
) -> Vec<u16> {
    let natural: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(c, h)| {
            rows.iter()
                .filter_map(|r| r.get(c))
                .map(|t| t.width())
                .chain(std::iter::once(h.width()))
                .max()
                .unwrap_or_default()
                .min(max.get(c).copied().unwrap_or(usize::MAX))
        })
        .collect();
    let spacing = headers.len().saturating_sub(1);
    let others: usize = natural
        .iter()
        .enumerate()
        .filter(|(c, _)| *c != flex)
        .map(|(_, w)| *w)
        .sum();
    let rest = usize::from(width).saturating_sub(others + spacing);
    natural
        .iter()
        .enumerate()
        .map(|(c, w)| {
            let w = if c == flex {
                rest.max(headers.get(c).map_or(0, |h| h.width()))
            } else {
                *w
            };
            u16::try_from(w).unwrap_or(u16::MAX)
        })
        .collect()
}

/// `text` in at most `width` columns of the terminal (a wide character
/// takes two), with `…` where it is cut.
pub fn fit(text: &str, width: u16) -> String {
    let width = usize::from(width);
    if fitting(text, width).0 == text.len() {
        return text.to_string();
    }
    let (end, _) = fitting(text, width.saturating_sub(1));
    format!("{}…", &text[..end])
}

/// `text` [`fit`] into `width` columns, filled up to them with spaces.
pub fn pad(text: &str, width: u16) -> String {
    let mut out = fit(text, width);
    let rest = usize::from(width).saturating_sub(out.width());
    out.extend(std::iter::repeat_n(' ', rest));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_characters_take_two_columns() {
        let rows = vec![vec!["プリンター".to_string(), "x".to_string()]];
        assert_eq!(
            fit_widths(40, &["NAME", "VENDOR"], &rows, &[20, 20], 1),
            [10, 29]
        );
        assert_eq!(fit("プリンター", 10), "プリンター");
        // Cut: what fits, with `…`, filled up to the width.
        assert_eq!(fit("プリンター", 6), "プリ…");
        assert_eq!(pad("プリンター", 6), "プリ… ");
        assert_eq!(pad("nas", 6), "nas   ");
    }

    /// `fit` keeps a text within the columns the terminal (and
    /// `fit_widths`, `pad`) measure, also for emoji in emoji style, flags
    /// and keycaps, whose characters alone measure less.
    #[test]
    fn fit_stays_within_the_columns_of_emoji_sequences() {
        for text in [
            "\u{2764}\u{fe0f}".repeat(8),
            "\u{1f1e6}\u{1f1f9}".repeat(8),
            "1\u{fe0f}\u{20e3}".repeat(8),
            "\u{1f469}\u{200d}\u{1f4bb}".repeat(8),
        ] {
            let out = fit(&text, 6);
            assert!(
                out.width() <= 6,
                "{text:?} fit to 6: {out:?}, {} columns",
                out.width()
            );
            assert_eq!(pad(&text, 6).width(), 6, "{text:?}");
        }
    }

    /// CJK at an odd width, combining marks, and the widths 0 and 1.
    #[test]
    fn fit_at_odd_widths() {
        let printer = "\u{30d7}\u{30ea}\u{30f3}";
        assert_eq!(fit(printer, 3), "\u{30d7}\u{2026}");
        assert_eq!(fit(printer, 1), "\u{2026}");
        assert_eq!(fit(printer, 0).width(), 1);
        assert_eq!(fit("e\u{301}e\u{301}e", 2), "e\u{301}\u{2026}");
        let long = "\u{301}".repeat(1 << 20);
        assert_eq!(fit(&long, 4), long);
    }
}
