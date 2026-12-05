//! The images of the README (`docs/screenshots`): the views drawn into a
//! test terminal and written as SVG, a terminal window in the colours of a
//! dark theme. Box lines, blocks and the braille dots of the graphs are
//! drawn as shapes, so the images do not depend on the fonts of the viewer.
//!
//! The tests that write files are ignored, `cargo test` writes nothing;
//! `scripts/screenshots.sh tui|gif|cli` runs them.

use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::PI;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use crossterm::event::KeyCode;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::{Buffer, Cell};
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use wanderlan_core::api::{
    History, HistoryParams, PeerHistory, Request, RttPoint, RttStats, Status, TrafficPoint,
    VlanPortTraffic, VlanTraffic,
};

use super::draw;
use super::tests::{connected, key, reply, typed, with_breakouts, with_forwards};
use crate::tui::app::{App, Reply, View};
use crate::tui::fixtures;

// ---- the SVG of a terminal ------------------------------------------------

/// Width and height of a cell, in px.
const CELL_W: f64 = 8.4;
const CELL_H: f64 = 17.0;
/// From the top of a cell to the baseline of its text.
const BASELINE: f64 = 12.8;
const FONT_SIZE: f64 = 14.0;
const FONTS: &str = "'DejaVu Sans Mono','JetBrains Mono',Menlo,Consolas,monospace";
/// Space around the cells, and the title bar of the window above them.
const PAD: f64 = 14.0;
const BAR: f64 = 30.0;

type Rgb = [u8; 3];

const fn rgb(hex: u32) -> Rgb {
    [(hex >> 16) as u8, (hex >> 8) as u8, hex as u8]
}

/// The default background and foreground of the terminal.
const BG: Rgb = rgb(0x1b1e24);
const FG: Rgb = rgb(0xd4d7dd);
/// The window around it.
const BAR_BG: Rgb = rgb(0x22262d);
const EDGE: Rgb = rgb(0x3a3f4b);

/// The first eight colours of the terminal: black, red, green, yellow,
/// blue, magenta, cyan and (light) gray.
const ANSI: [u32; 8] = [
    0x1b1e24, 0xe06c75, 0x98c379, 0xe5c07b, 0x61afef, 0xc678dd, 0x56b6c2, 0xabb2bf,
];

/// Colour `index` of the 16: the eight, dark gray, the eight lighter
/// (about 15 %), white.
fn ansi16(index: u8) -> Rgb {
    match index {
        0..8 => rgb(ANSI[usize::from(index)]),
        8 => rgb(0x5c6370),
        15 => rgb(0xffffff),
        _ => rgb(ANSI[usize::from(index & 7)]).map(|v| v + ((255 - v) as f64 * 0.15).round() as u8),
    }
}

/// The colour of a cell (`None`: the terminal's default).
fn ansi(color: Color) -> Option<Rgb> {
    Some(match color {
        Color::Reset => return None,
        Color::Black => ansi16(0),
        Color::Red => ansi16(1),
        Color::Green => ansi16(2),
        Color::Yellow => ansi16(3),
        Color::Blue => ansi16(4),
        Color::Magenta => ansi16(5),
        Color::Cyan => ansi16(6),
        Color::Gray => ansi16(7),
        Color::DarkGray => ansi16(8),
        Color::LightRed => ansi16(9),
        Color::LightGreen => ansi16(10),
        Color::LightYellow => ansi16(11),
        Color::LightBlue => ansi16(12),
        Color::LightMagenta => ansi16(13),
        Color::LightCyan => ansi16(14),
        Color::White => ansi16(15),
        Color::Rgb(r, g, b) => [r, g, b],
        Color::Indexed(i @ 0..16) => ansi16(i),
        Color::Indexed(i @ 16..232) => {
            let level = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
            let i = i - 16;
            [level(i / 36), level(i / 6 % 6), level(i % 6)]
        }
        Color::Indexed(i) => [8 + (i - 232) * 10; 3],
    })
}

/// `share` of `a` over `b`.
fn mix(a: Rgb, b: Rgb, share: f64) -> Rgb {
    let mut out = [0; 3];
    for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        *o = (f64::from(*x) * share + f64::from(y) * (1.0 - share)).round() as u8;
    }
    out
}

fn hex(c: Rgb) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

/// A number for SVG: at most two decimals, no trailing zeros.
fn num(v: f64) -> String {
    let s = format!("{v:.2}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "-0" { "0".into() } else { s.into() }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// How a cell looks: its colours resolved (reversed, dimmed) and its text
/// weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Look {
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    underline: bool,
}

fn look(cell: &Cell) -> Look {
    let mut fg = ansi(cell.fg).unwrap_or(FG);
    let mut bg = ansi(cell.bg).unwrap_or(BG);
    let m = cell.modifier;
    if m.contains(Modifier::REVERSED) {
        std::mem::swap(&mut fg, &mut bg);
    }
    if m.contains(Modifier::DIM) {
        fg = mix(fg, bg, 0.55);
    }
    if m.contains(Modifier::HIDDEN) {
        fg = bg;
    }
    Look {
        fg,
        bg,
        bold: m.contains(Modifier::BOLD),
        underline: m.contains(Modifier::UNDERLINED),
    }
}

/// The lines of a box-drawing character towards left, right, up and down:
/// 1 light, 2 double, 3 heavy.
fn box_lines(ch: char) -> Option<[u8; 4]> {
    Some(match ch {
        '─' | '╌' | '┄' => [1, 1, 0, 0],
        '━' => [3, 3, 0, 0],
        '│' | '╎' | '┆' => [0, 0, 1, 1],
        '┃' => [0, 0, 3, 3],
        '┌' | '╭' => [0, 1, 0, 1],
        '┐' | '╮' => [1, 0, 0, 1],
        '└' | '╰' => [0, 1, 1, 0],
        '┘' | '╯' => [1, 0, 1, 0],
        '├' => [0, 1, 1, 1],
        '┤' => [1, 0, 1, 1],
        '┬' => [1, 1, 0, 1],
        '┴' => [1, 1, 1, 0],
        '┼' => [1, 1, 1, 1],
        '═' => [2, 2, 0, 0],
        '║' => [0, 0, 2, 2],
        '╔' => [0, 2, 0, 2],
        '╗' => [2, 0, 0, 2],
        '╚' => [0, 2, 2, 0],
        '╝' => [2, 0, 2, 0],
        '╠' => [0, 2, 2, 2],
        '╣' => [2, 0, 2, 2],
        '╦' => [2, 2, 0, 2],
        '╩' => [2, 2, 2, 0],
        '╬' => [2, 2, 2, 2],
        '╴' => [1, 0, 0, 0],
        '╶' => [0, 1, 0, 0],
        '╵' => [0, 0, 1, 0],
        '╷' => [0, 0, 0, 1],
        _ => return None,
    })
}

/// The part of the cell a block element fills (x, y, width, height as
/// shares of the cell) and how much (the shades).
fn block(ch: char) -> Option<([f64; 4], f64)> {
    let lower = |eighths: f64| [0.0, 1.0 - eighths / 8.0, 1.0, eighths / 8.0];
    let left = |eighths: f64| [0.0, 0.0, eighths / 8.0, 1.0];
    Some(match ch {
        '▀' => ([0.0, 0.0, 1.0, 0.5], 1.0),
        '▔' => ([0.0, 0.0, 1.0, 0.125], 1.0),
        '▕' => ([0.875, 0.0, 0.125, 1.0], 1.0),
        '▐' => ([0.5, 0.0, 0.5, 1.0], 1.0),
        '░' => (lower(8.0), 0.25),
        '▒' => (lower(8.0), 0.5),
        '▓' => (lower(8.0), 0.75),
        // ▁▂▃▄▅▆▇█: the lower eighths.
        '\u{2581}'..='\u{2588}' => (lower(f64::from(u32::from(ch) - 0x2580)), 1.0),
        // ▉▊▋▌▍▎▏: the left eighths, from 7 down to 1.
        '\u{2589}'..='\u{258f}' => (left(f64::from(0x2590 - u32::from(ch))), 1.0),
        _ => return None,
    })
}

/// The dots of a braille character (bit 0-7 as in Unicode: 0x01, 0x02,
/// 0x04 the left column rows 0-2, 0x08, 0x10, 0x20 the right one, 0x40 and
/// 0x80 row 3 left and right).
fn braille(ch: char) -> Option<u8> {
    u8::try_from(u32::from(ch).checked_sub(0x2800)?).ok()
}

/// Where the dot of a bit is in its cell.
fn dot(bit: u8) -> (f64, f64) {
    let (column, row) = match bit {
        0..=2 => (0, bit),
        3..=5 => (1, bit - 3),
        6 => (0, 3),
        _ => (1, 3),
    };
    (
        CELL_W * if column == 0 { 0.25 } else { 0.75 },
        CELL_H * (0.125 + 0.25 * f64::from(row)),
    )
}

/// Filled rectangles and lines of one colour each, merged where they meet.
#[derive(Debug, Default)]
struct Shapes {
    /// Per colour and opacity (percent): x, y, width, height.
    rects: BTreeMap<(Rgb, u8), Vec<[f64; 4]>>,
    /// Per colour and stroke width (tenths of a px): x1, y1, x2, y2.
    lines: BTreeMap<(Rgb, u8), Vec<[f64; 4]>>,
}

impl Shapes {
    fn rect(&mut self, color: Rgb, opacity: u8, r: [f64; 4]) {
        let list = self.rects.entry((color, opacity)).or_default();
        if let Some(last) = list.last_mut()
            && (last[1] - r[1]).abs() < 0.01
            && (last[3] - r[3]).abs() < 0.01
            && (last[0] + last[2] - r[0]).abs() < 0.01
        {
            last[2] += r[2];
            return;
        }
        list.push(r);
    }

    fn line(&mut self, color: Rgb, width: u8, l: [f64; 4]) {
        self.lines.entry((color, width)).or_default().push(l);
    }

    /// The horizontal and the vertical lines joined where one goes on.
    fn merge_lines(&mut self) {
        for list in self.lines.values_mut() {
            let key = |l: &[f64; 4]| {
                let horizontal = (l[1] - l[3]).abs() < 0.01;
                // Lines on one row (or column) together, in their order.
                let (across, along) = if horizontal {
                    (l[1], l[0])
                } else {
                    (l[0], l[1])
                };
                (
                    !horizontal,
                    (across * 100.0).round() as i64,
                    (along * 100.0).round() as i64,
                )
            };
            list.sort_by_key(key);
            let mut merged: Vec<[f64; 4]> = Vec::with_capacity(list.len());
            for l in list.drain(..) {
                if let Some(last) = merged.last_mut() {
                    let same_row = (last[1] - last[3]).abs() < 0.01
                        && (l[1] - l[3]).abs() < 0.01
                        && (last[1] - l[1]).abs() < 0.01
                        && (last[2] - l[0]).abs() < 0.01;
                    let same_column = (last[0] - last[2]).abs() < 0.01
                        && (l[0] - l[2]).abs() < 0.01
                        && (last[0] - l[0]).abs() < 0.01
                        && (last[3] - l[1]).abs() < 0.01;
                    if same_row || same_column {
                        last[2] = l[2];
                        last[3] = l[3];
                        continue;
                    }
                }
                merged.push(l);
            }
            *list = merged;
        }
    }

    fn write(&self, svg: &mut String) {
        for ((color, opacity), rects) in &self.rects {
            let mut d = String::new();
            for r in rects {
                let _ = write!(
                    d,
                    "M{} {}h{}v{}h-{}z",
                    num(r[0]),
                    num(r[1]),
                    num(r[2]),
                    num(r[3]),
                    num(r[2])
                );
            }
            let opacity = if *opacity < 100 {
                format!(" fill-opacity=\"{}\"", num(f64::from(*opacity) / 100.0))
            } else {
                String::new()
            };
            let _ = writeln!(svg, "<path fill=\"{}\"{opacity} d=\"{d}\"/>", hex(*color));
        }
        for ((color, width), lines) in &self.lines {
            let mut d = String::new();
            for l in lines {
                let _ = write!(d, "M{} {}", num(l[0]), num(l[1]));
                if (l[1] - l[3]).abs() < 0.01 {
                    let _ = write!(d, "H{}", num(l[2]));
                } else {
                    let _ = write!(d, "V{}", num(l[3]));
                }
            }
            let _ = writeln!(
                svg,
                "<path fill=\"none\" stroke=\"{}\" stroke-width=\"{}\" stroke-linecap=\"square\" d=\"{d}\"/>",
                hex(*color),
                num(f64::from(*width) / 10.0)
            );
        }
    }
}

/// A buffer as SVG: a terminal window with `title` in its bar.
fn svg(buffer: &Buffer, title: &str) -> String {
    let area = buffer.area;
    let width = f64::from(area.width) * CELL_W + 2.0 * PAD;
    let height = BAR + f64::from(area.height) * CELL_H + 2.0 * PAD;
    let mut backgrounds = Shapes::default();
    let mut shapes = Shapes::default();
    let mut dots: BTreeMap<Rgb, Vec<(f64, f64, u8)>> = BTreeMap::new();
    let mut text = String::new();
    for y in 0..area.height {
        let top = f64::from(y) * CELL_H;
        // The text run being collected: its first column, look and text.
        let mut run: Option<(u16, Look, String)> = None;
        let flush = |run: &mut Option<(u16, Look, String)>, text: &mut String| {
            if let Some((start, style, s)) = run.take() {
                let s = s.trim_end();
                let chars = s.chars().count();
                let mut attrs = String::new();
                if style.fg != FG {
                    let _ = write!(attrs, " fill=\"{}\"", hex(style.fg));
                }
                if style.bold {
                    attrs.push_str(" font-weight=\"bold\"");
                }
                if chars > 1 {
                    let _ = write!(attrs, " textLength=\"{}\"", num(chars as f64 * CELL_W));
                }
                let _ = writeln!(
                    text,
                    "<text x=\"{}\" y=\"{}\"{attrs}>{}</text>",
                    num(f64::from(start) * CELL_W),
                    num(top + BASELINE),
                    escape(s)
                );
            }
        };
        for x in 0..area.width {
            let cell = &buffer[(area.x + x, area.y + y)];
            let style = look(cell);
            let left = f64::from(x) * CELL_W;
            if style.bg != BG {
                backgrounds.rect(style.bg, 100, [left, top, CELL_W, CELL_H]);
            }
            if style.underline {
                let at = top + CELL_H - 1.5;
                shapes.line(style.fg, 10, [left, at, left + CELL_W, at]);
            }
            let symbol = cell.symbol();
            let mut chars = symbol.chars();
            let ch = match (chars.next(), chars.next()) {
                (Some(ch), None) => ch,
                (None, _) => ' ',
                // A grapheme of several characters: as text.
                _ => '\u{fffd}',
            };
            let symbol = if symbol.is_empty() { " " } else { symbol };
            if ch == ' ' {
                // A space inside a run of text stays in it while the text
                // goes on in the same look.
                if let Some((_, l, s)) = &mut run {
                    let next = buffer
                        .cell((area.x + x + 1, area.y + y))
                        .map(|c| (c.symbol().to_string(), look(c)));
                    if next
                        .is_some_and(|(sym, n)| is_text(&sym) && n.fg == l.fg && n.bold == l.bold)
                    {
                        s.push(' ');
                        continue;
                    }
                }
                flush(&mut run, &mut text);
                continue;
            }
            let (cx, cy) = (left + CELL_W / 2.0, top + CELL_H / 2.0);
            if let Some(sides) = box_lines(ch) {
                flush(&mut run, &mut text);
                let half = [
                    [left, cy, cx, cy],
                    [cx, cy, left + CELL_W, cy],
                    [cx, top, cx, cy],
                    [cx, cy, cx, top + CELL_H],
                ];
                for (side, kind) in sides.iter().enumerate() {
                    let l = half[side];
                    match kind {
                        1 => shapes.line(style.fg, 10, l),
                        3 => shapes.line(style.fg, 20, l),
                        2 => {
                            let (dx, dy) = if side < 2 { (0.0, 1.5) } else { (1.5, 0.0) };
                            shapes.line(style.fg, 10, [l[0] - dx, l[1] - dy, l[2] - dx, l[3] - dy]);
                            shapes.line(style.fg, 10, [l[0] + dx, l[1] + dy, l[2] + dx, l[3] + dy]);
                        }
                        _ => {}
                    }
                }
            } else if let Some((part, share)) = block(ch) {
                flush(&mut run, &mut text);
                let r = [
                    left + part[0] * CELL_W,
                    top + part[1] * CELL_H,
                    part[2] * CELL_W,
                    part[3] * CELL_H,
                ];
                shapes.rect(style.fg, (share * 100.0).round() as u8, r);
            } else if let Some(bits) = braille(ch) {
                flush(&mut run, &mut text);
                if bits != 0 {
                    dots.entry(style.fg).or_default().push((left, top, bits));
                }
            } else {
                match &mut run {
                    Some((_, l, s)) if l.fg == style.fg && l.bold == style.bold => {
                        s.push_str(symbol);
                    }
                    _ => {
                        flush(&mut run, &mut text);
                        run = Some((x, style, symbol.to_string()));
                    }
                }
            }
        }
        flush(&mut run, &mut text);
    }
    shapes.merge_lines();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\">",
        w = num(width),
        h = num(height)
    );
    // The window: rounded, a bar with three dots and the title.
    let _ = writeln!(
        out,
        "<rect x=\"0.5\" y=\"0.5\" width=\"{}\" height=\"{}\" rx=\"10\" fill=\"{}\" stroke=\"{}\"/>",
        num(width - 1.0),
        num(height - 1.0),
        hex(BG),
        hex(EDGE)
    );
    let _ = writeln!(
        out,
        "<path fill=\"{}\" d=\"M1 {bar}V10.5A9.5 9.5 0 0 1 10.5 1H{r}A9.5 9.5 0 0 1 {e} 10.5V{bar}z\"/>",
        hex(BAR_BG),
        bar = num(BAR),
        r = num(width - 10.5),
        e = num(width - 1.0)
    );
    let _ = writeln!(
        out,
        "<path stroke=\"{}\" d=\"M1 {y}H{}\"/>",
        hex(EDGE),
        num(width - 1.0),
        y = num(BAR - 0.5)
    );
    for (i, color) in [0xe06c75, 0xe5c07b, 0x98c379].into_iter().enumerate() {
        let _ = writeln!(
            out,
            "<circle cx=\"{}\" cy=\"{}\" r=\"6\" fill=\"{}\"/>",
            num(20.0 + 20.0 * i as f64),
            num(BAR / 2.0),
            hex(rgb(color))
        );
    }
    let _ = writeln!(
        out,
        "<text x=\"{}\" y=\"{}\" text-anchor=\"middle\" font-family=\"{FONTS}\" font-size=\"13\" fill=\"{}\">{}</text>",
        num(width / 2.0),
        num(BAR / 2.0 + 4.5),
        hex(rgb(0x8b929e)),
        escape(title)
    );
    // The braille patterns used, one definition each.
    let patterns: BTreeSet<u8> = dots.values().flatten().map(|d| d.2).collect();
    if !patterns.is_empty() {
        out.push_str("<defs>\n");
        for bits in &patterns {
            let _ = write!(out, "<g id=\"b{bits:02x}\">");
            for bit in 0..8 {
                if bits & (1 << bit) != 0 {
                    let (x, y) = dot(bit);
                    let _ = write!(
                        out,
                        "<circle cx=\"{}\" cy=\"{}\" r=\"1.45\"/>",
                        num(x),
                        num(y)
                    );
                }
            }
            out.push_str("</g>\n");
        }
        out.push_str("</defs>\n");
    }
    let _ = writeln!(
        out,
        "<g transform=\"translate({} {})\">",
        num(PAD),
        num(BAR + PAD)
    );
    backgrounds.write(&mut out);
    shapes.write(&mut out);
    for (color, cells) in &dots {
        let _ = writeln!(out, "<g fill=\"{}\">", hex(*color));
        for (x, y, bits) in cells {
            let _ = writeln!(
                out,
                "<use href=\"#b{bits:02x}\" x=\"{}\" y=\"{}\"/>",
                num(*x),
                num(*y)
            );
        }
        out.push_str("</g>\n");
    }
    let _ = writeln!(
        out,
        "<g font-family=\"{FONTS}\" font-size=\"{}\" fill=\"{}\" xml:space=\"preserve\">",
        num(FONT_SIZE),
        hex(FG)
    );
    out.push_str(&text);
    out.push_str("</g>\n</g>\n</svg>\n");
    out
}

/// Whether a symbol is drawn as text (not blank, no line, block or dots).
fn is_text(symbol: &str) -> bool {
    let mut chars = symbol.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) => {
            ch != ' ' && box_lines(ch).is_none() && block(ch).is_none() && braille(ch).is_none()
        }
        (None, _) => false,
        _ => true,
    }
}

/// The screen of the app at this size, with the cursor where it shows
/// (a block: the cell reversed).
fn screen(app: &App, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("terminal");
    terminal.draw(|f| draw(f, app)).expect("draw");
    let backend = terminal.backend();
    let mut buffer = backend.buffer().clone();
    if backend.cursor_visible()
        && let Some(cell) = buffer.cell_mut(backend.cursor_position())
    {
        cell.modifier.toggle(Modifier::REVERSED);
    }
    buffer
}

/// Where the images go: `docs/screenshots` of the repository.
fn docs() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/screenshots");
    fs::create_dir_all(&dir).expect("docs/screenshots");
    dir
}

/// The frames of the demo, for `scripts/screenshots.sh gif`.
fn frames_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/screenshots/frames");
    fs::create_dir_all(&dir).expect("target/screenshots/frames");
    dir
}

// ---- text as the terminal shows it ---------------------------------------

/// The colour of a word of the command line's output.
fn keyword(word: &str) -> Option<Color> {
    match word {
        "ok" | "OK" => Some(Color::Green),
        "hint" => Some(Color::Cyan),
        "WARNING" | "warn" | "warning" => Some(Color::Yellow),
        "PROBLEM" | "BLOCKED" | "MISSING" | "error" | "ERROR" => Some(Color::Red),
        _ => None,
    }
}

/// What a command printed, in a terminal: its first line the command after
/// a prompt (cyan), then the output with its keywords coloured, then the
/// prompt again. Lines longer than the terminal wrap, as there.
fn terminal_text(text: &str) -> Buffer {
    const MAX: usize = 120;
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let chars: Vec<char> = line.trim_end().chars().collect();
        if chars.is_empty() {
            lines.push(String::new());
        }
        for part in chars.chunks(MAX) {
            lines.push(part.iter().collect());
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    let width = lines
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(0)
        .clamp(72, MAX);
    let area = Rect::new(
        0,
        0,
        u16::try_from(width + 1).expect("width"),
        u16::try_from(lines.len() + 1).expect("height"),
    );
    let mut buffer = Buffer::empty(area);
    let prompt = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
    for (y, line) in lines.iter().enumerate() {
        let y = u16::try_from(y).expect("row");
        if y == 0
            && let Some(command) = line.strip_prefix("$ ")
        {
            buffer.set_string(0, 0, "$", prompt);
            buffer.set_string(2, 0, command, Style::new().fg(Color::Cyan));
            continue;
        }
        // Words (letters, digits, _ and -) and what is between them.
        let mut x = 0;
        let mut word = String::new();
        let put = |word: &mut String, x: &mut u16, buffer: &mut Buffer| {
            if word.is_empty() {
                return;
            }
            let style = keyword(word).map_or(Style::new(), |c| Style::new().fg(c));
            buffer.set_string(*x, y, word.as_str(), style);
            *x += u16::try_from(word.chars().count()).expect("width");
            word.clear();
        };
        for ch in line.chars() {
            if ch.is_alphanumeric() || ch == '_' || ch == '-' {
                word.push(ch);
            } else {
                put(&mut word, &mut x, &mut buffer);
                buffer.set_string(x, y, ch.to_string(), Style::new());
                x += 1;
            }
        }
        put(&mut word, &mut x, &mut buffer);
    }
    let last = area.height - 1;
    buffer.set_string(0, last, "$", prompt);
    buffer.set_string(2, last, "\u{2588}", Style::new().fg(Color::Gray));
    buffer
}

// ---- the data: what the daemon recorded ---------------------------------

/// A peer whose traffic and round trips are made up: noise, slow waves
/// and now and then a transfer. Every value follows from the number of its
/// sample, so every frame of the demo continues the one before.
#[derive(Debug)]
struct Profile {
    name: &'static str,
    seed: u64,
    /// Typical rates in bit/s.
    rx: f64,
    tx: f64,
    /// A transfer: its rate, every how many samples, for how many.
    burst: (f64, u64, u64),
    /// Typical round trip and its jitter, in ms, and the share of probes
    /// lost.
    rtt: f64,
    jitter: f64,
    loss: f64,
}

const PROFILES: [Profile; 4] = [
    Profile {
        name: "office",
        seed: 11,
        rx: 2_400_000.0,
        tx: 520_000.0,
        burst: (5_200_000.0, 170, 42),
        rtt: 12.0,
        jitter: 2.5,
        loss: 0.03,
    },
    // Blocked by the loop guard: probes, no traffic.
    Profile {
        name: "lab",
        seed: 23,
        rx: 0.0,
        tx: 0.0,
        burst: (0.0, 1, 0),
        rtt: 3.0,
        jitter: 0.3,
        loss: 0.005,
    },
    Profile {
        name: "home",
        seed: 37,
        rx: 180_000.0,
        tx: 60_000.0,
        burst: (1_400_000.0, 230, 12),
        rtt: 8.5,
        jitter: 0.8,
        loss: 0.012,
    },
    Profile {
        name: "cabin",
        seed: 51,
        rx: 70_000.0,
        tx: 25_000.0,
        burst: (0.0, 1, 0),
        rtt: 24.0,
        jitter: 2.5,
        loss: 0.02,
    },
];

/// The clock of the data: from the history of the fixtures on.
const NOW_MS: u64 = fixtures::HISTORY_NOW_MS;
/// When "the daemon" started; another start than that of the fixtures, so
/// that its history replaces theirs.
const STARTED_MS: u64 = NOW_MS - 3_000_000;
const SAMPLE_MS: u64 = 2_000;
const PROBE_MS: u64 = 5_000;

/// A number in [0, 1) for a seed and a step (splitmix64).
fn unit(seed: u64, n: u64) -> f64 {
    let mut z = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(n.wrapping_mul(0xbf58_476d_1ce4_e5b9));
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

/// Noise that changes slowly: [`unit`] at whole `x`, smooth in between.
fn smooth(seed: u64, x: f64) -> f64 {
    let i = x.floor();
    let t = (1.0 - ((x - i) * PI).cos()) / 2.0;
    let (a, b) = (unit(seed, i as u64), unit(seed, i as u64 + 1));
    a + (b - a) * t
}

impl Profile {
    /// Received and sent at sample `n`, in bit/s.
    fn rates(&self, n: u64) -> (u64, u64) {
        let wave = 0.55 + 0.9 * smooth(self.seed, n as f64 / 23.0);
        let noise = 0.85 + 0.3 * unit(self.seed + 1, n);
        let (rate, every, length) = self.burst;
        // A transfer ramps up and down within a few samples.
        let phase = (n + self.seed * 7) % every;
        let ramp = phase.min(length.saturating_sub(phase)).min(4) as f64 / 4.0;
        let burst = if phase < length { rate * ramp } else { 0.0 };
        let burst = burst * (0.9 + 0.2 * unit(self.seed + 2, n));
        (
            (self.rx * wave * noise + burst) as u64,
            (self.tx * wave * (1.9 - noise) + burst * 0.04) as u64,
        )
    }

    /// The round trip of probe `n` (`None`: lost).
    fn round_trip(&self, n: u64) -> Option<f32> {
        if unit(self.seed + 3, n) < self.loss {
            return None;
        }
        let slow = smooth(self.seed + 4, n as f64 / 9.0) - 0.5;
        let fast = unit(self.seed + 5, n).powi(3);
        Some((self.rtt + self.jitter * (1.6 * slow + 1.5 * fast)) as f32)
    }
}

/// What the daemon recorded until `now_ms`: the last 11 minutes.
fn history_at(now_ms: u64) -> History {
    let first = |step: u64| (now_ms - 660_000 - STARTED_MS) / step;
    let last = |step: u64| (now_ms - STARTED_MS) / step;
    let peers = PROFILES
        .iter()
        .map(|p| PeerHistory {
            name: p.name.into(),
            traffic: (first(SAMPLE_MS)..=last(SAMPLE_MS))
                .map(|n| {
                    let (rx, tx) = p.rates(n);
                    TrafficPoint(STARTED_MS + n * SAMPLE_MS, rx, tx)
                })
                .collect(),
            rtt: (first(PROBE_MS)..=last(PROBE_MS))
                .map(|n| RttPoint(STARTED_MS + n * PROBE_MS, p.round_trip(n)))
                .collect(),
        })
        .collect();
    History {
        now_ms,
        started_ms: STARTED_MS,
        interval_ms: SAMPLE_MS,
        peers,
        trunks: Vec::new(),
    }
}

/// The status of the app with the rates and round trips of `history`: the
/// last sample, the statistics of the last 60 probes.
fn live_status(app: &App, history: &History) -> Status {
    let mut status = app.status.clone().expect("a status");
    for peer in &mut status.peers {
        let Some(h) = history.peers.iter().find(|h| h.name == peer.name) else {
            continue;
        };
        if let Some(last) = h.traffic.last() {
            peer.rx_bps = last.1;
            peer.tx_bps = last.2;
        }
        let window = &h.rtt[h.rtt.len().saturating_sub(60)..];
        let answered: Vec<f64> = window.iter().filter_map(|p| p.1.map(f64::from)).collect();
        if answered.is_empty() {
            continue;
        }
        peer.rtt_ms = window.iter().rev().find_map(|p| p.1).map(f64::from);
        let jitter = answered
            .windows(2)
            .map(|w| (w[1] - w[0]).abs())
            .sum::<f64>()
            / (answered.len().max(2) - 1) as f64;
        peer.rtt_stats = Some(RttStats {
            min_ms: answered.iter().copied().fold(f64::MAX, f64::min),
            avg_ms: answered.iter().sum::<f64>() / answered.len() as f64,
            max_ms: answered.iter().copied().fold(0.0, f64::max),
            jitter_ms: jitter,
            loss_percent: 100.0 * (window.len() - answered.len()) as f64 / window.len() as f64,
            samples: u32::try_from(window.len()).expect("samples"),
        });
    }
    status
}

/// The traffic per VLAN at the last sample of `history`: the rates of the
/// peers shared out over their VLANs, the trunk carrying all of it.
fn vlan_traffic(history: &History) -> VlanTraffic {
    const SHARES: [(&str, &[(u16, f64)]); 4] = [
        ("office", &[(10, 0.12), (20, 0.85), (30, 0.03)]),
        ("lab", &[(20, 0.0), (30, 0.0)]),
        ("home", &[(10, 0.7), (20, 0.3)]),
        ("cabin", &[(10, 1.0)]),
    ];
    let port =
        |port: String, peer: Option<&str>, vid: u16, rx_bps: u64, tx_bps: u64| VlanPortTraffic {
            port,
            peer: peer.map(str::to_string),
            vid,
            rx_bps,
            tx_bps,
            rx_bytes: rx_bps * 300,
            tx_bytes: tx_bps * 300,
            rx_packets: rx_bps / 4000,
            tx_packets: tx_bps / 4000,
        };
    let mut ports = Vec::new();
    let mut trunk: BTreeMap<u16, (u64, u64)> = BTreeMap::new();
    for (peer, shares) in SHARES {
        let last = history
            .peers
            .iter()
            .find(|p| p.name == peer)
            .and_then(|p| p.traffic.last())
            .map_or((0, 0), |p| (p.1, p.2));
        for &(vid, share) in shares {
            let rx = (last.0 as f64 * share) as u64;
            let tx = (last.1 as f64 * share) as u64;
            ports.push(port(format!("vx-{peer}"), Some(peer), vid, rx, tx));
            // What comes in by the tunnels leaves by the trunk.
            let t = trunk.entry(vid).or_default();
            t.0 += tx;
            t.1 += rx;
        }
    }
    for (vid, (rx, tx)) in trunk {
        ports.push(port("ens19".into(), None, vid, rx, tx));
    }
    VlanTraffic {
        available: true,
        note: None,
        ports,
        sampled_ms: Some(history.now_ms),
    }
}

/// The app over the made-up data, its clock running.
struct Live {
    app: App,
    now_ms: u64,
}

impl Live {
    fn new(app: App) -> Self {
        let mut live = Self {
            app,
            now_ms: NOW_MS,
        };
        live.advance(0);
        live
    }

    /// Another state of the app at the same time (the breakouts).
    fn switch(&mut self, app: App) {
        self.app = app;
        self.advance(0);
    }

    /// Lets `secs` pass: what the daemon recorded meanwhile, its status.
    fn advance(&mut self, secs: u64) {
        self.now_ms += secs * 1000;
        let history = history_at(self.now_ms);
        let status = live_status(&self.app, &history);
        reply(
            &mut self.app,
            Request::History(HistoryParams::default()),
            Reply::Traffic(Box::new(history)),
        );
        reply(
            &mut self.app,
            Request::Status,
            Reply::Status(Box::new(status)),
        );
    }

    fn key(&mut self, code: KeyCode) {
        key(&mut self.app, code);
    }

    /// The traffic per VLAN, sampled now (the window of a peer asks).
    fn vlan_traffic(&mut self) {
        let traffic = vlan_traffic(&history_at(self.now_ms));
        let request = Request::VlanTraffic(self.app.vlan_traffic_wanted().unwrap_or_default());
        reply(&mut self.app, request, Reply::VlanTraffic(traffic));
    }

    fn svg(&self, width: u16, height: u16) -> String {
        svg(&screen(&self.app, width, height), "wanderlan")
    }
}

// ---- the images ----------------------------------------------------------

#[test]
#[ignore = "writes docs/screenshots: scripts/screenshots.sh tui"]
fn tui() {
    let dir = docs();
    let save = |name: &str, live: &Live, width: u16, height: u16| {
        fs::write(dir.join(format!("{name}.svg")), live.svg(width, height)).expect("write");
    };
    let mut live = Live::new(connected());
    save("overview", &live, 120, 40);
    live.key(KeyCode::Enter);
    live.vlan_traffic();
    save("peer", &live, 100, 40);
    live.key(KeyCode::Esc);
    live.key(KeyCode::Char('2'));
    save("sites", &live, 120, 24);
    live.key(KeyCode::Char('3'));
    save("vlans", &live, 120, 24);
    live.app.log.zone = crate::tui::localtime::from_rule("CET-1CEST,M3.5.0,M10.5.0/3");
    live.key(KeyCode::Char(View::Log.key()));
    save("log", &live, 120, 24);
    live.key(KeyCode::Char(View::Settings.key()));
    save("settings", &live, 120, 30);
    live.key(KeyCode::Char(View::Macs.key()));
    reply(
        &mut live.app,
        Request::MacTable,
        Reply::Macs(crate::tui::fixtures::macs()),
    );
    live.key(KeyCode::Down);
    save("macs", &live, 120, 24);
    live.key(KeyCode::Char('1'));
    live.key(KeyCode::Char('?'));
    save("help", &live, 120, 40);
    let mut breakouts = Live::new(with_breakouts());
    breakouts.key(KeyCode::Char(View::Breakout.key()));
    breakouts.key(KeyCode::Down);
    save("breakout", &breakouts, 120, 24);
    let mut nat = Live::new(with_forwards());
    nat.key(KeyCode::Char(View::Nat.key()));
    save("nat", &nat, 120, 24);
}

#[test]
#[ignore = "writes target/screenshots/frames: scripts/screenshots.sh gif"]
fn demo() {
    let dir = frames_dir();
    let mut frames: Vec<(String, f64)> = Vec::new();
    let mut shot = |live: &Live, secs: f64| frames.push((live.svg(120, 40), secs));
    let mut live = Live::new(connected());
    // The overview, its graph moving on.
    for _ in 0..3 {
        shot(&live, 1.0);
        live.advance(8);
    }
    // A peer: its traffic, round trips and VLANs.
    live.key(KeyCode::Enter);
    live.vlan_traffic();
    for _ in 0..3 {
        shot(&live, 1.0);
        live.advance(8);
    }
    // The next peers: one blocked by the loop guard, then home.
    live.key(KeyCode::Right);
    live.vlan_traffic();
    shot(&live, 1.2);
    live.key(KeyCode::Right);
    live.vlan_traffic();
    shot(&live, 1.8);
    live.key(KeyCode::Esc);
    live.advance(4);
    shot(&live, 1.5);
    // The sites as a tree, then searched.
    live.key(KeyCode::Char('2'));
    shot(&live, 2.5);
    live.key(KeyCode::Char('/'));
    typed(&mut live.app, "h");
    shot(&live, 0.6);
    typed(&mut live.app, "o");
    shot(&live, 2.0);
    live.key(KeyCode::Esc);
    shot(&live, 1.0);
    live.key(KeyCode::Char('3'));
    shot(&live, 2.5);
    // The local breakouts of this site (hq a client of office there).
    live.switch(with_breakouts());
    live.key(KeyCode::Char(View::Breakout.key()));
    live.key(KeyCode::Down);
    shot(&live, 2.5);
    live.switch(connected());
    live.key(KeyCode::Char(View::Settings.key()));
    shot(&live, 2.5);
    live.key(KeyCode::Char('?'));
    shot(&live, 2.5);
    live.key(KeyCode::Esc);
    live.key(KeyCode::Char('1'));
    for _ in 0..3 {
        live.advance(8);
        shot(&live, 1.0);
    }
    let mut list = String::new();
    for (i, (svg, secs)) in frames.iter().enumerate() {
        let name = format!("frame-{i:03}.svg");
        fs::write(dir.join(&name), svg).expect("write");
        let _ = writeln!(list, "{name} {secs}");
    }
    fs::write(dir.join("frames.txt"), list).expect("write");
}

#[test]
#[ignore = "reads docs/screenshots/cli-*.txt: scripts/screenshots.sh cli"]
fn cli() {
    let dir = docs();
    for name in ["status", "invite", "perf", "kernel"] {
        let text = fs::read_to_string(dir.join(format!("cli-{name}.txt"))).expect("read");
        fs::write(
            dir.join(format!("cli-{name}.svg")),
            svg(&terminal_text(&text), "root@hq: ~"),
        )
        .expect("write");
    }
}

#[test]
fn every_kind_of_cell_has_its_shape() {
    let mut buffer = Buffer::empty(Rect::new(0, 0, 12, 2));
    buffer.set_string(0, 0, "┌─┐a<b>&", Style::new().fg(Color::Cyan));
    buffer.set_string(0, 1, "⣿▄█", Style::new().fg(Color::Green));
    buffer.set_string(
        4,
        1,
        "sel",
        Style::new().add_modifier(Modifier::REVERSED | Modifier::BOLD),
    );
    let svg = svg(&buffer, "t");
    // The corners and the line between them as one path, two lines.
    assert!(svg.contains("stroke=\"#56b6c2\""), "{svg}");
    assert!(svg.contains(">a&lt;b&gt;&amp;</text>"), "{svg}");
    // All eight dots of ⣿, the block and the half block as rectangles.
    assert_eq!(svg.matches("<circle cx").count() - 3, 8, "{svg}");
    assert!(svg.contains("<use href=\"#bff\""), "{svg}");
    assert!(
        svg.contains("<path fill=\"#98c379\" d=\"M8.4 25.5h8.4v8.5h-8.4zM16.8 17h"),
        "{svg}"
    );
    // Reversed: the default colours swapped.
    assert!(
        svg.contains("<path fill=\"#d4d7dd\" d=\"M33.6 17h25.2v17h-25.2z\"/>"),
        "{svg}"
    );
    assert!(
        svg.contains("fill=\"#1b1e24\" font-weight=\"bold\" textLength=\"25.2\">sel</text>"),
        "{svg}"
    );
}
