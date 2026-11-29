//! SETUP: the setup wizard on the device, in the U1 look (U6). Draws one
//! [`pocketops_core::setup::wizard::Question`] at a time, with the text
//! being typed in an [`Editor`].
//!
//! Tokens and passphrases are masked; Tab reveals only their last 4
//! characters, so the user can check what they typed. The editor's text is
//! wiped from memory when it is dropped or cleared.

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{
    PrimitiveStyle, PrimitiveStyleBuilder, Rectangle, RoundedRectangle, StrokeAlignment,
};
use pocketops_core::console::keys::Key;
use pocketops_core::model::Health;
use pocketops_core::setup::wizard::{Ask, Question};
use zeroize::Zeroizing;

use crate::assets::{BOLD_9, Face, REGULAR_9, SEMIBOLD_11};
use crate::theme::{ui, ui_health};
use crate::ui::frame::{self, TopBar};
use crate::ui::text::{self, Align};
use crate::widgets;
use crate::{HEIGHT, WIDTH};

/// Longest text the editor takes (URLs, tokens, paths).
pub const MAX_TEXT: usize = 256;
/// Characters revealed at the end of a masked field.
const REVEALED: usize = 4;
/// Marks text cut at its start or middle.
const CUT: char = '…';

/// Left edge of the content.
const LEFT: i32 = 6;
/// Width of the content.
const TEXT_W: u32 = 308;
/// Baseline of the first title line, and the distance between title lines.
const TITLE_BASE: i32 = 32;
const TITLE_LINE: i32 = 14;
/// Distance between 9 px text lines.
const SMALL_LINE: i32 = 11;
/// Height of one list row.
const ROW: i32 = 15;
/// Height of the text field.
const FIELD_H: u32 = 22;

/// Characters of `face` (monospace) that fit in `px` pixels.
fn cols(face: &Face, px: u32) -> usize {
    let advance = face
        .glyphs
        .first()
        .map_or(1, |g| u32::from(g.advance).max(1));
    usize::try_from(px / advance).unwrap_or(0)
}

/// Columns of the field's text (inside the box, leaving room for the cursor).
fn field_cols() -> usize {
    cols(&SEMIBOLD_11, TEXT_W - 20)
}

/// What a key did to the [`Editor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditorAction {
    /// The text or its display changed (or nothing happened); redraw.
    Edit,
    /// Enter: submit the text.
    Submit,
    /// Escape: previous question.
    Back,
    /// Ctrl-Q: leave setup (the wizard asks first).
    Cancel,
}

/// A single-line text field. Masked fields show `*` per character.
#[derive(Debug, Default)]
pub struct Editor {
    text: Zeroizing<String>,
    masked: bool,
    reveal: bool,
}

/// Masks for `typed` hidden characters; past 26 the last one is `+`.
fn masks(typed: usize) -> String {
    const MAX: usize = 26;
    if typed <= MAX {
        "*".repeat(typed)
    } else {
        format!("{}+", "*".repeat(MAX - 1))
    }
}

impl Editor {
    /// An empty field.
    #[must_use]
    pub fn new(masked: bool) -> Self {
        Self {
            text: Zeroizing::new(String::new()),
            masked,
            reveal: false,
        }
    }

    /// A field holding `text` (a default the user can edit).
    #[must_use]
    pub fn with_text(text: &str, masked: bool) -> Self {
        let mut e = Self::new(masked);
        e.text.extend(text.chars().take(MAX_TEXT));
        e
    }

    /// Handle one key.
    pub fn on(&mut self, key: Key) -> EditorAction {
        match key {
            Key::Enter => return EditorAction::Submit,
            Key::Escape => return EditorAction::Back,
            Key::Ctrl('q') => return EditorAction::Cancel,
            Key::Char(c) if !c.is_control() && self.len() < MAX_TEXT => self.text.push(c),
            Key::Backspace => {
                self.text.pop();
            }
            Key::Ctrl('u') => self.clear(),
            Key::Tab if self.masked => self.reveal = !self.reveal,
            _ => {}
        }
        EditorAction::Edit
    }

    /// The text typed.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Characters typed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.text.chars().count()
    }

    /// Nothing typed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Whether the field is masked.
    #[must_use]
    pub fn masked(&self) -> bool {
        self.masked
    }

    /// Wipe the text.
    pub fn clear(&mut self) {
        // Zeroizing wipes the old buffer when it is replaced.
        self.text = Zeroizing::new(String::new());
        self.reveal = false;
    }

    /// What the field shows in `cols` columns: masks (with the last 4
    /// characters when revealed), or the end of plain text with `…` in
    /// front when it is cut.
    #[must_use]
    pub fn shown(&self, cols: usize) -> String {
        let n = self.len();
        if self.masked {
            if self.reveal && n > 0 {
                let keep = n.min(REVEALED);
                let tail: String = self.text.chars().skip(n - keep).collect();
                return format!("{}{}", masks(n - keep), latin1(&tail));
            }
            return masks(n);
        }
        let text = latin1(&self.text);
        let len = text.chars().count();
        if len <= cols {
            return text;
        }
        let tail: String = text.chars().skip(len - (cols - 1)).collect();
        format!("{CUT}{tail}")
    }
}

/// `s` in characters the generated faces have (Latin-1, `…` and the
/// arrows): `✗` becomes `x`, control characters a space, anything else
/// outside them `?`.
#[must_use]
pub fn latin1(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '…' | '←' | '↑' | '→' | '↓' => out.push(c),
            '✗' => out.push('x'),
            c if c.is_control() => out.push(' '),
            c if u32::from(c) <= 0xFF => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

/// Draw `s` in `face` with its baseline at `y`.
fn line<D>(target: &mut D, face: &Face, s: &str, y: i32, fg: Rgb565) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let shown = text::fit(face, s, TEXT_W);
    text::draw(target, face, &shown, LEFT, y, Align::Left, fg, ui::BG).map(|_| ())
}

/// The body, error and warning lines, wrapped at words, with their colours;
/// at most `max` lines. The error and warning are kept whole first so they
/// are never cut; the body then gets what is left.
fn text_lines(q: &Question, max: usize) -> Vec<(String, Rgb565)> {
    let red = ui_health(Health::Crit);
    let mut messages = Vec::new();
    for m in [&q.error, &q.warning].into_iter().flatten() {
        let room = max.saturating_sub(messages.len()).min(4);
        messages.extend(
            text::wrap(&REGULAR_9, &latin1(m), TEXT_W, room)
                .into_iter()
                .map(|l| (l, red)),
        );
    }
    let mut body: Vec<String> = q
        .body
        .iter()
        .flat_map(|para| text::wrap(&REGULAR_9, &latin1(para), TEXT_W, usize::MAX))
        .collect();
    let room = max.saturating_sub(messages.len());
    if body.len() > room && room > 0 {
        body.truncate(room);
        if let Some(last) = body.last_mut() {
            *last = text::fit(&REGULAR_9, &format!("{last}{CUT}"), TEXT_W).into_owned();
        }
    } else {
        body.truncate(room);
    }
    let mut lines: Vec<(String, Rgb565)> = body.into_iter().map(|l| (l, ui::TEXT2)).collect();
    lines.extend(messages);
    lines
}

/// Draw 9 px lines whose first baseline is just below `top`; returns the y
/// below them.
fn draw_lines<D>(target: &mut D, top: i32, lines: &[(String, Rgb565)]) -> Result<i32, D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let mut y = top + 9;
    for (l, fg) in lines {
        line(target, &REGULAR_9, l, y, *fg)?;
        y += SMALL_LINE;
    }
    Ok(y - 9 + 4)
}

/// Rows of [`ROW`] that fit between `top` and the footer.
fn slots(top: i32) -> usize {
    usize::try_from((frame::CONTENT_BOTTOM - 1 - top) / ROW).unwrap_or(0)
}

/// One option: a row with the selection bar when `on`, and a checkbox when
/// `checked` is given.
fn option<D>(
    target: &mut D,
    top: i32,
    label: &str,
    on: bool,
    checked: Option<bool>,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let bg = if on {
        RoundedRectangle::with_equal_corners(
            Rectangle::new(
                Point::new(4, top),
                Size::new(312, (ROW - 1).cast_unsigned()),
            ),
            Size::new(4, 4),
        )
        .into_styled(PrimitiveStyle::with_fill(ui::CARD_SEL))
        .draw(target)?;
        ui::CARD_SEL
    } else {
        ui::BG
    };
    let mut x = 12;
    if let Some(checked) = checked {
        let shape = RoundedRectangle::with_equal_corners(
            Rectangle::new(Point::new(x, top + 2), Size::new(9, 9)),
            Size::new(2, 2),
        );
        if checked {
            shape
                .into_styled(PrimitiveStyle::with_fill(ui::ACCENT))
                .draw(target)?;
        } else {
            shape
                .into_styled(
                    PrimitiveStyleBuilder::new()
                        .stroke_color(ui::TEXT2)
                        .stroke_width(1)
                        .stroke_alignment(StrokeAlignment::Inside)
                        .build(),
                )
                .draw(target)?;
        }
        x += 15;
    }
    let room = (316 - x).unsigned_abs();
    let shown = fit_middle(&latin1(label), cols(&SEMIBOLD_11, room));
    let fg = if on { ui::TEXT } else { ui::TEXT2 };
    text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        x,
        top + 12,
        Align::Left,
        fg,
        bg,
    )
    .map(|_| ())
}

/// A scrolling list of `labels` from `top`, `cursor` selected; `checked`
/// gives the checkboxes of a pick-several list.
fn options<D>(
    target: &mut D,
    top: i32,
    labels: &[String],
    checked: Option<&[bool]>,
    cursor: usize,
) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let win = widgets::window(labels.len(), slots(top), cursor);
    let mut y = top;
    let more = |target: &mut D, n: usize, where_: &str, y: i32| {
        text::draw(
            target,
            &REGULAR_9,
            &format!("{n} more {where_}"),
            27,
            y + 11,
            Align::Left,
            ui::MUTED,
            ui::BG,
        )
        .map(|_| ())
    };
    if win.above() > 0 {
        more(target, win.above(), "above", y)?;
        y += ROW;
    }
    for (i, label) in labels.iter().enumerate().take(win.end).skip(win.start) {
        let check = checked.map(|c| c.get(i).copied().unwrap_or(false));
        option(target, y, label, i == cursor, check)?;
        y += ROW;
    }
    if win.below() > 0 {
        more(target, win.below(), "below", y)?;
    }
    Ok(())
}

/// The text field: a rounded box with the editor's text and a cursor.
fn field<D>(target: &mut D, top: i32, editor: &Editor) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    let shape = RoundedRectangle::with_equal_corners(
        Rectangle::new(Point::new(LEFT, top), Size::new(TEXT_W, FIELD_H)),
        Size::new(5, 5),
    );
    shape
        .into_styled(PrimitiveStyle::with_fill(ui::CARD))
        .draw(target)?;
    shape
        .into_styled(
            PrimitiveStyleBuilder::new()
                .stroke_color(ui::ACCENT)
                .stroke_width(1)
                .stroke_alignment(StrokeAlignment::Inside)
                .build(),
        )
        .draw(target)?;
    let shown = editor.shown(field_cols());
    let w = text::draw(
        target,
        &SEMIBOLD_11,
        &shown,
        LEFT + 7,
        top + 15,
        Align::Left,
        ui::TEXT,
        ui::CARD,
    )?;
    let x = LEFT + 8 + i32::try_from(w).unwrap_or(0);
    Rectangle::new(Point::new(x, top + 5), Size::new(1, 12))
        .into_styled(PrimitiveStyle::with_fill(ui::ACCENT))
        .draw(target)
}

/// Fit `s` into `max` characters by cutting its middle, so both the start
/// and the end stay readable (serial device paths differ at the end).
#[must_use]
pub fn fit_middle(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        return s.to_owned();
    }
    if max < 8 {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        if max > 0 {
            out.push(CUT);
        }
        return out;
    }
    let head = max * 2 / 5;
    let tail = max - head - 1;
    let start: String = s.chars().take(head).collect();
    let end: String = s.chars().skip(n - tail).collect();
    format!("{start}{CUT}{end}")
}

/// The fingerprint in two lines of 16 bytes each (`AB:` per byte).
fn fingerprint_lines(fp: &str) -> Vec<String> {
    let cut = fp
        .char_indices()
        .filter(|(_, c)| *c == ':')
        .nth(15)
        .map_or(fp.len(), |(i, _)| i + 1);
    let (a, b) = fp.split_at(cut);
    [a, b]
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| (*s).to_owned())
        .collect()
}

/// Lines of the review summary, wrapped at words, each with its colour:
/// untested sources stand out.
#[must_use]
pub fn review_lines(lines: &[String]) -> Vec<(String, Rgb565)> {
    lines
        .iter()
        .flat_map(|l| {
            let fg = if l.ends_with("(untested)") {
                ui_health(Health::Warn)
            } else {
                ui::TEXT
            };
            text::wrap(&REGULAR_9, &latin1(l), TEXT_W, usize::MAX)
                .into_iter()
                .map(move |w| (w, fg))
        })
        .collect()
}

/// Review lines that fit between `top` and the footer, leaving one for
/// the scroll hint.
fn review_rows(top: i32) -> usize {
    usize::try_from((frame::CONTENT_BOTTOM - 2 - top) / SMALL_LINE)
        .unwrap_or(1)
        .saturating_sub(1)
}

/// Draw the setup screen for `q`. `editor` holds the text being typed for
/// text and secret questions. `cursor` is the selected option for lists
/// (yes is 0 and no is 1 for a yes/no question), and the first line shown
/// for the review.
///
/// # Errors
/// Propagates the draw target's error.
#[allow(clippy::too_many_lines)] // one arm per kind of question reads best as a table
pub fn draw<D>(target: &mut D, q: &Question, editor: &Editor, cursor: usize) -> Result<(), D::Error>
where
    D: DrawTarget<Color = Rgb565>,
{
    Rectangle::new(Point::zero(), Size::new(WIDTH, HEIGHT))
        .into_styled(PrimitiveStyle::with_fill(ui::BG))
        .draw(target)?;
    let busy = matches!(q.kind, Ask::Testing { .. });
    frame::top_bar(
        target,
        &TopBar {
            title: "Setup",
            page: None,
            age: None,
            clock: if busy { "" } else { "^Q quit" },
        },
    )?;
    let title = text::wrap(&SEMIBOLD_11, &latin1(&q.title), TEXT_W, 2);
    let mut y = TITLE_BASE;
    for l in &title {
        line(target, &SEMIBOLD_11, l, y, ui::TEXT)?;
        y += TITLE_LINE;
    }
    let top = y - TITLE_LINE + 6;
    // A second title line takes the room of one text line.
    let extra = title.len().saturating_sub(1);
    let lines = |max: usize| text_lines(q, max.saturating_sub(extra));

    match &q.kind {
        Ask::Choose {
            options: labels, ..
        } => {
            let y = draw_lines(target, top, &lines(5))?;
            options(target, y, labels, None, cursor)?;
            frame::footer(target, &[("⏎", "ok"), ("↑↓", "choose"), ("esc", "back")])
        }
        Ask::MultiChoose {
            options: labels,
            selected,
        } => {
            let y = draw_lines(target, top, &lines(4))?;
            options(target, y, labels, Some(selected), cursor)?;
            frame::footer(target, &[("space", "pick"), ("⏎", "done"), ("esc", "back")])
        }
        Ask::Confirm { .. } => {
            let y = draw_lines(target, top, &lines(6))?;
            options(
                target,
                y,
                &["yes".to_owned(), "no".to_owned()],
                None,
                cursor,
            )?;
            frame::footer(target, &[("y", "yes"), ("n", "no"), ("esc", "back")])
        }
        Ask::Text { default } => {
            let mut lines = lines(6);
            if let Some(d) = default.as_deref().filter(|d| !d.is_empty()) {
                lines.push((latin1(&format!("Empty: {d}")), ui::MUTED));
            }
            let y = draw_lines(target, top, &lines)?;
            field(target, y, editor)?;
            frame::footer(target, &[("⏎", "ok"), ("esc", "back"), ("^U", "clear")])
        }
        Ask::Secret | Ask::NewPassphrase | Ask::Passphrase => {
            let y = draw_lines(target, top, &lines(6))?;
            field(target, y, editor)?;
            frame::footer(target, &[("tab", "last 4"), ("⏎", "ok"), ("esc", "back")])
        }
        Ask::Fingerprint {
            fingerprint,
            where_to_look,
        } => {
            let mut y = draw_lines(target, top, &lines(3))? + 9;
            for l in fingerprint_lines(fingerprint) {
                line(target, &BOLD_9, &l, y, ui::TEXT)?;
                y += 13;
            }
            y += 3;
            for l in text::wrap(&REGULAR_9, &latin1(where_to_look), TEXT_W, 3) {
                line(target, &REGULAR_9, &l, y, ui::TEXT2)?;
                y += SMALL_LINE;
            }
            frame::footer(
                target,
                &[("y", "it matches"), ("n", "it doesn't"), ("esc", "back")],
            )
        }
        Ask::Testing { source } => {
            let what = if source.is_empty() {
                "Please wait".to_owned()
            } else {
                format!("Connecting to {source}; this can take a few seconds.")
            };
            let y = draw_lines(target, top, &lines(4))?;
            let wrapped: Vec<(String, Rgb565)> = text::wrap(&REGULAR_9, &latin1(&what), TEXT_W, 2)
                .into_iter()
                .map(|l| (l, ui::TEXT))
                .collect();
            draw_lines(target, y, &wrapped)?;
            frame::footer(target, &[])
        }
        Ask::Review { lines } => {
            let messages = text_lines(q, 3);
            let y = draw_lines(target, top, &messages)?;
            let all = review_lines(lines);
            let rows = review_rows(y);
            let start = cursor.min(all.len().saturating_sub(rows));
            let shown: Vec<(String, Rgb565)> = all.iter().skip(start).take(rows).cloned().collect();
            let below = draw_lines(target, y, &shown)?;
            let hidden = all.len().saturating_sub(start + rows);
            let scrolls = start > 0 || hidden > 0;
            if scrolls {
                let note = format!("{start} above, {hidden} below");
                line(target, &REGULAR_9, &note, below + 7, ui::MUTED)?;
                frame::footer(target, &[("⏎", "save"), ("↑↓", "scroll"), ("esc", "back")])
            } else {
                frame::footer(target, &[("⏎", "save"), ("esc", "back")])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(e: &mut Editor, s: &str) {
        for c in s.chars() {
            assert_eq!(e.on(Key::Char(c)), EditorAction::Edit);
        }
    }

    #[test]
    fn editor_types_deletes_and_submits() {
        let mut e = Editor::new(false);
        typed(&mut e, "https://pve");
        e.on(Key::Backspace);
        assert_eq!(e.text(), "https://pv");
        assert_eq!(e.on(Key::Enter), EditorAction::Submit);
        assert_eq!(e.on(Key::Escape), EditorAction::Back);
        assert_eq!(e.on(Key::Ctrl('q')), EditorAction::Cancel);
        e.on(Key::Ctrl('u'));
        assert!(e.is_empty());
    }

    #[test]
    fn masked_field_reveals_only_the_last_four() {
        let mut e = Editor::new(true);
        typed(&mut e, "secret-1234");
        assert_eq!(e.shown(field_cols()), "***********");
        e.on(Key::Tab);
        assert_eq!(e.shown(field_cols()), "*******1234");
        e.on(Key::Tab);
        assert!(!e.shown(field_cols()).contains("1234"));
        // Short: nothing more than what was typed is revealed.
        let mut e = Editor::new(true);
        typed(&mut e, "ab");
        e.on(Key::Tab);
        assert_eq!(e.shown(field_cols()), "ab");
        // Tab does nothing on a plain field.
        let mut e = Editor::new(false);
        e.on(Key::Tab);
        assert!(e.is_empty());
    }

    #[test]
    fn long_text_shows_its_end_and_stops_at_the_limit() {
        let mut e = Editor::new(false);
        for _ in 0..MAX_TEXT + 10 {
            e.on(Key::Char('a'));
        }
        assert_eq!(e.len(), MAX_TEXT);
        let shown = e.shown(field_cols());
        assert_eq!(shown.chars().count(), field_cols());
        assert!(shown.starts_with(CUT));
    }

    #[test]
    fn non_latin1_text_is_replaced() {
        assert_eq!(latin1("Testing pve…"), "Testing pve…");
        assert_eq!(latin1("a → b"), "a → b");
        assert_eq!(latin1("a ✗"), "a x");
        assert_eq!(latin1("µ°·"), "µ°·");
        assert_eq!(latin1("日"), "?");
    }

    #[test]
    fn long_rows_keep_their_start_and_end() {
        let p = "/dev/serial/by-id/usb-FTDI_FT232R_USB_UART_A10K3XYZ-if00-port0";
        let f = fit_middle(p, 32);
        assert_eq!(f.chars().count(), 32);
        assert!(f.starts_with("/dev/serial"), "{f}");
        assert!(f.ends_with("if00-port0"), "{f}");
        assert_eq!(fit_middle("short", 32), "short");
        assert_eq!(fit_middle("abcdefghij", 4), "abc…");
    }

    #[test]
    fn fingerprint_splits_after_sixteen_bytes() {
        let fp = vec!["AB"; 32].join(":");
        let lines = fingerprint_lines(&fp);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].len(), 48);
        assert_eq!(format!("{}{}", lines[0], lines[1]), fp);
        // Both lines fit the screen in the 9 px face.
        for l in &lines {
            assert!(text::width(&BOLD_9, l) <= TEXT_W, "{l}");
        }
    }

    #[test]
    fn every_literal_drawn_is_in_the_faces() {
        for s in [
            "Setup",
            "^Q quit",
            "Empty: pve",
            "Please wait",
            "Connecting to pve; this can take a few seconds.",
            "3 above, 4 below",
            "more above below yes no …",
            "ok choose back esc space pick done clear ^U tab last 4 save scroll",
            "it matches it doesn't ⏎↑↓",
            "3A:F1:09",
        ] {
            for c in s.chars() {
                for f in [&SEMIBOLD_11, &REGULAR_9, &BOLD_9] {
                    assert_eq!(f.glyph(c).map(|g| g.ch), Some(c), "{c:?} in {s:?}");
                }
            }
        }
    }
}
