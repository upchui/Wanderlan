//! The review screen: diff against the running configuration, apply, and
//! the result of the apply.

use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::Line;
use ratatui::widgets::{Clear, Paragraph};

use super::{diagnostic_line, diagnostic_text, titled};
use crate::tui::app::{App, Origin, Review, ReviewState};
use crate::tui::diff::{DiffKind, DiffLine};
use crate::tui::{format, theme};

/// Rows of the footer at most.
const FOOTER_MAX: usize = 8;

pub fn draw(frame: &mut Frame, app: &App, review: &Review, area: Rect) {
    frame.render_widget(Clear, area);
    let title = match (review.origin, &review.state) {
        (_, ReviewState::Applied(_)) => {
            format!(" Applied: {} - waiting for confirmation ", review.label)
        }
        (Origin::Draft, _) => " Review: draft against the running configuration ".to_string(),
        (Origin::Wizard, _) => " Review: setup against the running configuration ".to_string(),
    };
    let block = titled(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let width = usize::from(inner.width);
    let mut footer: Vec<Line> = Vec::new();
    for (text, style) in footer_texts(app, review) {
        footer.extend(
            format::wrap(&text, width)
                .into_iter()
                .map(|l| Line::styled(l, style)),
        );
    }
    footer.truncate(FOOTER_MAX);
    let footer_height = u16::try_from(footer.len()).unwrap_or_default();
    let [main, rule, foot] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(footer_height),
    ])
    .areas(inner);
    frame.render_widget(Paragraph::new("─".repeat(width)).style(theme::dim()), rule);
    frame.render_widget(Paragraph::new(footer), foot);

    let lines: Vec<Line> = match &review.state {
        ReviewState::Applied(applied) => {
            let mut lines = vec![Line::styled("Changes made to the system:", theme::bold())];
            if applied.changes.is_empty() {
                lines.push(Line::styled("  none", theme::dim()));
            }
            lines.extend(
                applied
                    .changes
                    .iter()
                    .map(|c| Line::raw(format!("  - {c}"))),
            );
            if !applied.warnings.is_empty() {
                lines.push(Line::raw(""));
                lines.extend(applied.warnings.iter().map(diagnostic_line));
            }
            lines
        }
        _ => review.lines.iter().map(diff_line).collect(),
    };
    let total = lines.len();
    frame.render_widget(Paragraph::new(lines).scroll((review.scroll, 0)), main);
    super::list::scrollbar(
        frame,
        main,
        0,
        0,
        total,
        usize::from(review.scroll),
        usize::from(main.height),
    );
}

/// A line of a diff, coloured by its kind.
fn diff_line(line: &DiffLine) -> Line<'static> {
    let style = match line.kind {
        DiffKind::Header => theme::bold(),
        DiffKind::Hunk => Style::new().fg(Color::Cyan),
        DiffKind::Added => theme::ok(),
        DiffKind::Removed => theme::bad(),
        DiffKind::Context => Style::new(),
        DiffKind::Note => theme::dim(),
    };
    Line::styled(line.text.clone(), style)
}

/// What a kept revision of the network changed (from the log), coloured
/// as the review shows a diff.
pub fn change(
    frame: &mut Frame,
    revision: u64,
    lines: Option<&[DiffLine]>,
    scroll: u16,
    area: Rect,
) {
    frame.render_widget(Clear, area);
    let block = titled(format!(" Revision {revision}: what it changed "));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let lines: Vec<Line> = match lines {
        None => vec![Line::styled("Asking the daemon ...", theme::dim())],
        Some([]) => vec![Line::styled(
            "It changed nothing in network.toml but its number.",
            theme::dim(),
        )],
        Some(lines) => lines.iter().map(diff_line).collect(),
    };
    let total = lines.len();
    frame.render_widget(Paragraph::new(lines).scroll((scroll, 0)), inner);
    super::list::scrollbar(
        frame,
        inner,
        0,
        0,
        total,
        usize::from(scroll),
        usize::from(inner.height),
    );
}

fn footer_texts(app: &App, review: &Review) -> Vec<(String, Style)> {
    let mut out = Vec::new();
    let strong_bad = theme::bad().patch(theme::bold());
    match &review.state {
        ReviewState::Ready if review.is_valid() => {
            out.push((
                format!(
                    "Enter applies the change. Then confirm it with c within {}; otherwise it is rolled back automatically.",
                    format::duration(review.commit_timeout)
                ),
                Style::new(),
            ));
            out.extend(
                review
                    .problems
                    .iter()
                    .filter(|d| !d.is_error())
                    .map(diagnostic_text),
            );
        }
        ReviewState::Ready => {
            let errors = review.problems.iter().filter(|d| d.is_error()).count();
            out.push((
                format!("Cannot apply: {errors} error(s). Esc goes back to fix them."),
                strong_bad,
            ));
            out.extend(
                review
                    .problems
                    .iter()
                    .filter(|d| d.is_error())
                    .map(diagnostic_text),
            );
        }
        ReviewState::Applying => out.push(("Applying ...".into(), theme::warn())),
        ReviewState::Failed(e) => {
            out.push((
                format!("The daemon refused the change: {}", e.message),
                strong_bad,
            ));
            out.extend(e.diagnostics.iter().map(diagnostic_text));
            out.push((
                "Enter tries again, Esc goes back to the draft.".into(),
                Style::new(),
            ));
        }
        ReviewState::Applied(applied) => {
            let secs = app
                .pending()
                .map_or(applied.confirm_within_secs, |p| p.remaining_secs);
            out.push((
                format!(
                    "Check that everything still works (Esc closes this window), then press c to keep the change. Without confirmation it is rolled back in {secs} s; r rolls back now."
                ),
                theme::warn(),
            ));
        }
    }
    out
}
