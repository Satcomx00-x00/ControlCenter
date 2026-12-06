//! Terminal emulator in pure Rust: `vt100` keeps the screen state (escape
//! sequences, colours, alternate screen, scrollback), this module draws it on
//! a canvas and turns key presses into the bytes a terminal sends.

use std::num::NonZeroU16;

use wasm_bindgen::JsCast;
use web_sys::{CanvasRenderingContext2d, HtmlCanvasElement, KeyboardEvent};

pub const BG: &str = "#0d1117";
pub const FG: &str = "#d1d7e0";
const SELECTION: &str = "rgba(56, 139, 253, 0.40)";
const FONT_FAMILY: &str =
    "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace";
const SCROLLBACK: usize = 5000;

/// The 16 base colours (tuned for a dark background).
const BASE16: [&str; 16] = [
    "#1b1f24", "#ff7b72", "#7ee787", "#e3b341", "#79c0ff", "#d2a8ff", "#56d4dd", "#c9d1d9",
    "#6e7681", "#ffa198", "#a5f0b0", "#f2cc60", "#a5d6ff", "#e2c5ff", "#87e4ec", "#ffffff",
];

fn indexed(i: u8) -> String {
    match i {
        0..=15 => BASE16[i as usize].to_string(),
        16..=231 => {
            let i = i - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + v as u32 * 40 };
            format!(
                "rgb({},{},{})",
                level(i / 36),
                level(i / 6 % 6),
                level(i % 6)
            )
        }
        232..=255 => {
            let v = 8 + (i as u32 - 232) * 10;
            format!("rgb({v},{v},{v})")
        }
    }
}

fn color(c: vt100::Color, default: &str, bold: bool) -> String {
    match c {
        vt100::Color::Default => default.to_string(),
        // Bold text in one of the 8 normal colours uses the bright variant.
        vt100::Color::Idx(i) if bold && i < 8 => indexed(i + 8),
        vt100::Color::Idx(i) => indexed(i),
        vt100::Color::Rgb(r, g, b) => format!("rgb({r},{g},{b})"),
    }
}

#[derive(Default)]
pub struct Callbacks {
    pub title: Option<String>,
}

impl vt100::Callbacks for Callbacks {
    fn set_window_title(&mut self, _: &mut vt100::Screen, title: &[u8]) {
        self.title = Some(String::from_utf8_lossy(title).into_owned());
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Pos {
    pub row: u16,
    pub col: u16,
}

pub struct TermView {
    pub parser: vt100::Parser<Callbacks>,
    canvas: HtmlCanvasElement,
    ctx: CanvasRenderingContext2d,
    font_px: f64,
    cell_w: f64,
    cell_h: f64,
    pub rows: u16,
    pub cols: u16,
    pub focused: bool,
    /// Anchor and current end of a mouse selection, in visible cells.
    pub selection: Option<(Pos, Pos)>,
    pub frame_pending: bool,
}

fn nz(v: u16) -> NonZeroU16 {
    NonZeroU16::new(v.max(1)).expect("non-zero")
}

impl TermView {
    pub fn new(canvas: HtmlCanvasElement) -> Self {
        let ctx: CanvasRenderingContext2d = canvas
            .get_context("2d")
            .ok()
            .flatten()
            .expect("2d canvas")
            .unchecked_into();
        let mut v = TermView {
            parser: vt100::Parser::new_with_callbacks(
                nz(24),
                nz(80),
                SCROLLBACK,
                Callbacks::default(),
            ),
            canvas,
            ctx,
            font_px: 14.0,
            cell_w: 8.0,
            cell_h: 18.0,
            rows: 24,
            cols: 80,
            focused: false,
            selection: None,
            frame_pending: false,
        };
        v.measure();
        v
    }

    fn font(&self, bold: bool, italic: bool) -> String {
        format!(
            "{}{}{}px {FONT_FAMILY}",
            if italic { "italic " } else { "" },
            if bold { "bold " } else { "" },
            self.font_px
        )
    }

    fn measure(&mut self) {
        self.ctx.set_font(&self.font(false, false));
        let w = self
            .ctx
            .measure_text("MMMMMMMMMM")
            .map(|m| m.width() / 10.0)
            .unwrap_or(8.0);
        self.cell_w = w.max(1.0);
        self.cell_h = (self.font_px * 1.3).ceil();
    }

    pub fn font_size(&self) -> f64 {
        self.font_px
    }

    pub fn set_font_size(&mut self, px: f64) {
        self.font_px = px.clamp(8.0, 32.0);
        self.measure();
    }

    /// Sizes the grid to fill `width` x `height` CSS pixels. Returns the new
    /// (cols, rows) when they changed.
    pub fn fit(&mut self, width: f64, height: f64) -> Option<(u16, u16)> {
        let cols = ((width / self.cell_w).floor() as u16).clamp(2, 500);
        let rows = ((height / self.cell_h).floor() as u16).clamp(2, 300);
        let dpr = web_sys::window()
            .map(|w| w.device_pixel_ratio())
            .unwrap_or(1.0);
        let css_w = cols as f64 * self.cell_w;
        let css_h = rows as f64 * self.cell_h;
        self.canvas.set_width((css_w * dpr).round() as u32);
        self.canvas.set_height((css_h * dpr).round() as u32);
        let style = self.canvas.style();
        let _ = style.set_property("width", &format!("{css_w}px"));
        let _ = style.set_property("height", &format!("{css_h}px"));
        let _ = self.ctx.set_transform(dpr, 0.0, 0.0, dpr, 0.0, 0.0);
        let changed = (cols, rows) != (self.cols, self.rows);
        if changed {
            self.cols = cols;
            self.rows = rows;
            self.parser.set_size(nz(rows), nz(cols));
            self.selection = None;
        }
        changed.then_some((cols, rows))
    }

    /// Blank screen for a new session.
    pub fn reset(&mut self) {
        self.parser = vt100::Parser::new_with_callbacks(
            nz(self.rows),
            nz(self.cols),
            SCROLLBACK,
            Callbacks::default(),
        );
        self.selection = None;
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    pub fn title(&self) -> Option<String> {
        self.parser.callbacks().title.clone()
    }

    /// Moves the view `lines` up (positive) or down in the scrollback.
    pub fn scroll(&mut self, lines: i32) {
        let screen = self.parser.screen_mut();
        let pos = (screen.scrollback() as i64 + lines as i64).max(0) as usize;
        screen.set_scrollback(pos);
    }

    pub fn reset_scroll(&mut self) {
        self.parser.screen_mut().set_scrollback(0);
    }

    pub fn cell_at(&self, x: f64, y: f64) -> Pos {
        Pos {
            row: ((y / self.cell_h).floor().max(0.0) as u16).min(self.rows - 1),
            col: ((x / self.cell_w).floor().max(0.0) as u16).min(self.cols - 1),
        }
    }

    fn ordered(&self) -> Option<(Pos, Pos)> {
        let (a, b) = self.selection?;
        if a == b {
            return None;
        }
        Some(if a <= b { (a, b) } else { (b, a) })
    }

    pub fn selected_text(&self) -> Option<String> {
        let (a, b) = self.ordered()?;
        let text = self
            .parser
            .screen()
            .contents_between(a.row, a.col, b.row, b.col + 1);
        (!text.is_empty()).then_some(text)
    }

    fn in_selection(sel: Option<(Pos, Pos)>, row: u16, col: u16) -> bool {
        sel.is_some_and(|(a, b)| {
            let p = Pos { row, col };
            p >= a && p <= b
        })
    }

    pub fn render(&self) {
        let ctx = &self.ctx;
        let (cw, ch) = (self.cell_w, self.cell_h);
        ctx.set_fill_style_str(BG);
        ctx.fill_rect(0.0, 0.0, self.cols as f64 * cw, self.rows as f64 * ch);
        ctx.set_text_baseline("middle");
        let screen = self.parser.screen();
        let sel = self.ordered();
        let mut font = String::new();
        let mut fill = String::new();
        let mut set_font = |ctx: &CanvasRenderingContext2d, f: String| {
            if f != font {
                ctx.set_font(&f);
                font = f;
            }
        };

        for row in 0..self.rows {
            let y = row as f64 * ch;
            let mut col = 0;
            while col < self.cols {
                let Some(cell) = screen.cell(row, col) else {
                    col += 1;
                    continue;
                };
                if cell.is_wide_continuation() {
                    col += 1;
                    continue;
                }
                let width = if cell.is_wide() { 2 } else { 1 };
                let x = col as f64 * cw;
                let mut fg = color(cell.fgcolor(), FG, cell.bold());
                let mut bg = color(cell.bgcolor(), BG, false);
                if cell.inverse() {
                    std::mem::swap(&mut fg, &mut bg);
                }
                if bg != BG {
                    ctx.set_fill_style_str(&bg);
                    fill.clear();
                    ctx.fill_rect(x, y, (width as f64 * cw).ceil(), ch);
                }
                let text = cell.contents();
                if !text.is_empty() && text != " " {
                    set_font(ctx, self.font(cell.bold(), cell.italic()));
                    if fill != fg {
                        ctx.set_fill_style_str(&fg);
                        fill = fg.clone();
                    }
                    ctx.set_global_alpha(if cell.dim() { 0.6 } else { 1.0 });
                    let _ = ctx.fill_text_with_max_width(
                        text,
                        x,
                        y + ch / 2.0 + 0.5,
                        width as f64 * cw,
                    );
                    ctx.set_global_alpha(1.0);
                }
                if cell.underline() {
                    ctx.set_fill_style_str(&fg);
                    fill = fg;
                    ctx.fill_rect(x, y + ch - 2.0, width as f64 * cw, 1.0);
                }
                if Self::in_selection(sel, row, col) {
                    ctx.set_fill_style_str(SELECTION);
                    fill.clear();
                    ctx.fill_rect(x, y, (width as f64 * cw).ceil(), ch);
                }
                col += width;
            }
        }

        // Cursor: a block when the terminal has focus, an outline otherwise.
        if screen.scrollback() == 0 && !screen.hide_cursor() {
            let (r, c) = screen.cursor_position();
            if r < self.rows && c < self.cols {
                let (x, y) = (c as f64 * cw, r as f64 * ch);
                if self.focused {
                    ctx.set_fill_style_str(FG);
                    ctx.fill_rect(x, y, cw, ch);
                    if let Some(cell) = screen.cell(r, c) {
                        let t = cell.contents();
                        if !t.is_empty() {
                            ctx.set_font(&self.font(cell.bold(), cell.italic()));
                            ctx.set_fill_style_str(BG);
                            let _ = ctx.fill_text_with_max_width(t, x, y + ch / 2.0 + 0.5, cw);
                        }
                    }
                } else {
                    ctx.set_stroke_style_str(FG);
                    ctx.stroke_rect(x + 0.5, y + 0.5, cw - 1.0, ch - 1.0);
                }
            }
        }
    }
}

/// Bytes a terminal sends for a special key, or `None` when the key types
/// text (handled by the input event, which also covers IME and mobile).
pub fn key_bytes(ev: &KeyboardEvent, app_cursor: bool) -> Option<Vec<u8>> {
    let key = ev.key();
    let (ctrl, alt, shift) = (ev.ctrl_key(), ev.alt_key(), ev.shift_key());
    let modifier = 1 + shift as u8 + 2 * alt as u8 + 4 * ctrl as u8;
    let cursor = |c: char| -> Vec<u8> {
        if modifier > 1 {
            format!("\x1b[1;{modifier}{c}").into_bytes()
        } else if app_cursor {
            format!("\x1bO{c}").into_bytes()
        } else {
            format!("\x1b[{c}").into_bytes()
        }
    };
    let tilde = |n: u8| -> Vec<u8> {
        if modifier > 1 {
            format!("\x1b[{n};{modifier}~").into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let bytes = match key.as_str() {
        "Enter" => b"\r".to_vec(),
        "Backspace" if ctrl => b"\x08".to_vec(),
        "Backspace" => b"\x7f".to_vec(),
        "Tab" if shift => b"\x1b[Z".to_vec(),
        "Tab" => b"\t".to_vec(),
        "Escape" => b"\x1b".to_vec(),
        "ArrowUp" => cursor('A'),
        "ArrowDown" => cursor('B'),
        "ArrowRight" => cursor('C'),
        "ArrowLeft" => cursor('D'),
        "Home" => cursor('H'),
        "End" => cursor('F'),
        "Insert" => tilde(2),
        "Delete" => tilde(3),
        "PageUp" => tilde(5),
        "PageDown" => tilde(6),
        "F1" => b"\x1bOP".to_vec(),
        "F2" => b"\x1bOQ".to_vec(),
        "F3" => b"\x1bOR".to_vec(),
        "F4" => b"\x1bOS".to_vec(),
        "F5" => tilde(15),
        "F6" => tilde(17),
        "F7" => tilde(18),
        "F8" => tilde(19),
        "F9" => tilde(20),
        "F10" => tilde(21),
        "F11" => tilde(23),
        "F12" => tilde(24),
        k if k.chars().count() == 1 && ctrl && !alt => {
            let c = k.chars().next()?.to_ascii_lowercase();
            let code = match c {
                'a'..='z' => c as u8 - b'a' + 1,
                '@' | ' ' | '2' => 0,
                '[' | '3' => 27,
                '\\' | '4' => 28,
                ']' | '5' => 29,
                '^' | '6' => 30,
                '_' | '-' | '7' => 31,
                '?' | '8' => 127,
                _ => return None,
            };
            vec![code]
        }
        // Alt+key: ESC prefix (Meta), as xterm does. AltGr (ctrl+alt) types text.
        k if k.chars().count() == 1 && alt && !ctrl => {
            let mut v = vec![0x1b];
            v.extend_from_slice(k.as_bytes());
            v
        }
        _ => return None,
    };
    Some(bytes)
}
