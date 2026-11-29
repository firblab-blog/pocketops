//! An 80×24 terminal grid fed by what the device sends, parsed by `vte`
//! (alacritty's escape-sequence parser).
//!
//! The device's output is untrusted: a compromised box can send anything.
//! So the grid is fixed-size, every count from a sequence is clamped to the
//! screen, scrollback is capped, and only a plain VT100 subset is acted on:
//! printing, cursor movement, erase, insert/delete, scroll regions, bold and
//! reverse. Everything else is ignored, in particular:
//! - **queries are never answered** (cursor position, device attributes):
//!   an answer would be bytes sent without the user typing them;
//! - OSC (titles, clipboard, hyperlinks) and DCS strings do nothing.

use std::collections::VecDeque;

use vte::{Params, Parser, Perform};

/// Columns.
pub const COLS: usize = 80;
/// Rows.
pub const ROWS: usize = 24;
/// Most lines kept in scrollback.
pub const SCROLLBACK: usize = 500;

/// One character cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    /// The character (`' '` when empty).
    pub ch: char,
    /// Bold.
    pub bold: bool,
    /// Reverse video.
    pub reverse: bool,
}

impl Cell {
    /// An empty cell.
    pub const BLANK: Self = Self {
        ch: ' ',
        bold: false,
        reverse: false,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Pen {
    bold: bool,
    reverse: bool,
}

#[derive(Debug, Clone)]
struct Screen {
    grid: Vec<Cell>,
    scrollback: VecDeque<Vec<Cell>>,
    row: usize,
    col: usize,
    /// The last column was written: the next print wraps first.
    wrap_pending: bool,
    pen: Pen,
    saved: (usize, usize, Pen),
    top: usize,
    bottom: usize,
    cursor_visible: bool,
    bell: bool,
}

impl Screen {
    fn new() -> Self {
        Self {
            grid: vec![Cell::BLANK; COLS * ROWS],
            scrollback: VecDeque::new(),
            row: 0,
            col: 0,
            wrap_pending: false,
            pen: Pen::default(),
            saved: (0, 0, Pen::default()),
            top: 0,
            bottom: ROWS - 1,
            cursor_visible: true,
            bell: false,
        }
    }

    fn blank(&self) -> Cell {
        // Erased cells keep reverse video (how full-screen menus paint
        // their background), never bold.
        Cell {
            reverse: self.pen.reverse,
            ..Cell::BLANK
        }
    }

    fn row_mut(&mut self, r: usize) -> &mut [Cell] {
        &mut self.grid[r * COLS..(r + 1) * COLS]
    }

    fn clear_cells(&mut self, r: usize, from: usize, to: usize) {
        let b = self.blank();
        for c in &mut self.row_mut(r)[from..to] {
            *c = b;
        }
    }

    /// Scroll the region up by `n`; lines leaving the top of a full-screen
    /// region go to scrollback.
    fn scroll_up(&mut self, n: usize) {
        let n = n.min(self.bottom + 1 - self.top);
        for _ in 0..n {
            if self.top == 0 && self.bottom == ROWS - 1 {
                if self.scrollback.len() == SCROLLBACK {
                    self.scrollback.pop_front();
                }
                self.scrollback.push_back(self.grid[..COLS].to_vec());
            }
            self.grid.copy_within(
                (self.top + 1) * COLS..(self.bottom + 1) * COLS,
                self.top * COLS,
            );
            self.clear_cells(self.bottom, 0, COLS);
        }
    }

    fn scroll_down(&mut self, n: usize) {
        let n = n.min(self.bottom + 1 - self.top);
        for _ in 0..n {
            self.grid
                .copy_within(self.top * COLS..self.bottom * COLS, (self.top + 1) * COLS);
            self.clear_cells(self.top, 0, COLS);
        }
    }

    fn linefeed(&mut self) {
        self.wrap_pending = false;
        if self.row == self.bottom {
            self.scroll_up(1);
        } else if self.row < ROWS - 1 {
            self.row += 1;
        }
    }

    fn reverse_index(&mut self) {
        self.wrap_pending = false;
        if self.row == self.top {
            self.scroll_down(1);
        } else {
            self.row = self.row.saturating_sub(1);
        }
    }

    fn goto(&mut self, row: usize, col: usize) {
        self.row = row.min(ROWS - 1);
        self.col = col.min(COLS - 1);
        self.wrap_pending = false;
    }

    /// Insert (`down`) or delete blank lines at the cursor, inside the
    /// scroll region.
    fn shift_lines(&mut self, n: usize, down: bool) {
        if self.row < self.top || self.row > self.bottom {
            return;
        }
        let (top, bottom) = (self.top, self.bottom);
        self.top = self.row;
        if down {
            self.scroll_down(n);
        } else {
            self.scroll_up_in_place(n);
        }
        (self.top, self.bottom) = (top, bottom);
        self.col = 0;
        self.wrap_pending = false;
    }

    /// Like `scroll_up` but never to scrollback (deleted lines are gone).
    fn scroll_up_in_place(&mut self, n: usize) {
        let n = n.min(self.bottom + 1 - self.top);
        for _ in 0..n {
            self.grid.copy_within(
                (self.top + 1) * COLS..(self.bottom + 1) * COLS,
                self.top * COLS,
            );
            self.clear_cells(self.bottom, 0, COLS);
        }
    }

    fn erase_display(&mut self, mode: u16) {
        match mode {
            0 => {
                self.clear_cells(self.row, self.col, COLS);
                for r in self.row + 1..ROWS {
                    self.clear_cells(r, 0, COLS);
                }
            }
            1 => {
                for r in 0..self.row {
                    self.clear_cells(r, 0, COLS);
                }
                self.clear_cells(self.row, 0, self.col + 1);
            }
            2 | 3 => {
                for r in 0..ROWS {
                    self.clear_cells(r, 0, COLS);
                }
                if mode == 3 {
                    self.scrollback.clear();
                }
            }
            _ => {}
        }
    }

    fn sgr(&mut self, params: &Params) {
        if params.is_empty() {
            self.pen = Pen::default();
        }
        for p in params {
            match p.first().copied().unwrap_or(0) {
                0 => self.pen = Pen::default(),
                1 => self.pen.bold = true,
                22 => self.pen.bold = false,
                7 => self.pen.reverse = true,
                27 => self.pen.reverse = false,
                // Colours, underline, blink, …: not shown on this screen.
                _ => {}
            }
        }
    }
}

/// The `n`th parameter, with 0 or missing meaning `default` (VT100 rule
/// for counts and positions), clamped to `max`.
fn arg(params: &Params, n: usize, default: u16, max: usize) -> usize {
    let v = params
        .iter()
        .nth(n)
        .and_then(|p| p.first().copied())
        .filter(|v| *v != 0)
        .unwrap_or(default);
    usize::from(v).min(max)
}

impl Perform for Screen {
    fn print(&mut self, c: char) {
        if self.wrap_pending {
            self.col = 0;
            self.linefeed();
        }
        let cell = Cell {
            ch: c,
            bold: self.pen.bold,
            reverse: self.pen.reverse,
        };
        let (r, col) = (self.row, self.col);
        self.row_mut(r)[col] = cell;
        if self.col == COLS - 1 {
            self.wrap_pending = true;
        } else {
            self.col += 1;
        }
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x07 => self.bell = true,
            0x08 => {
                self.col = self.col.saturating_sub(1);
                self.wrap_pending = false;
            }
            0x09 => {
                self.col = ((self.col / 8 + 1) * 8).min(COLS - 1);
                self.wrap_pending = false;
            }
            0x0a..=0x0c => self.linefeed(),
            0x0d => {
                self.col = 0;
                self.wrap_pending = false;
            }
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        if ignore {
            return;
        }
        if !intermediates.is_empty() {
            // Private modes: only cursor visibility (`?25h` / `?25l`).
            if intermediates == b"?"
                && matches!(action, 'h' | 'l')
                && params.iter().any(|p| p.first() == Some(&25))
            {
                self.cursor_visible = action == 'h';
            }
            return;
        }
        let (row, col) = (self.row, self.col);
        match action {
            'A' => self.goto(row.saturating_sub(arg(params, 0, 1, ROWS)), col),
            'B' | 'e' => self.goto(row + arg(params, 0, 1, ROWS), col),
            'C' | 'a' => self.goto(row, col + arg(params, 0, 1, COLS)),
            'D' => self.goto(row, col.saturating_sub(arg(params, 0, 1, COLS))),
            'E' => self.goto(row + arg(params, 0, 1, ROWS), 0),
            'F' => self.goto(row.saturating_sub(arg(params, 0, 1, ROWS)), 0),
            'G' | '`' => self.goto(row, arg(params, 0, 1, COLS) - 1),
            'd' => self.goto(arg(params, 0, 1, ROWS) - 1, col),
            'H' | 'f' => self.goto(arg(params, 0, 1, ROWS) - 1, arg(params, 1, 1, COLS) - 1),
            'J' => self.erase_display(
                params
                    .iter()
                    .next()
                    .and_then(|p| p.first().copied())
                    .unwrap_or(0),
            ),
            'K' => match params
                .iter()
                .next()
                .and_then(|p| p.first().copied())
                .unwrap_or(0)
            {
                0 => self.clear_cells(row, col, COLS),
                1 => self.clear_cells(row, 0, col + 1),
                2 => self.clear_cells(row, 0, COLS),
                _ => {}
            },
            'L' => self.shift_lines(arg(params, 0, 1, ROWS), true),
            'M' => self.shift_lines(arg(params, 0, 1, ROWS), false),
            'P' => {
                let n = arg(params, 0, 1, COLS - col);
                self.row_mut(row).copy_within(col + n.., col);
                self.clear_cells(row, COLS - n, COLS);
            }
            '@' => {
                let n = arg(params, 0, 1, COLS - col);
                self.row_mut(row).copy_within(col..COLS - n, col + n);
                self.clear_cells(row, col, col + n);
            }
            'X' => {
                let n = arg(params, 0, 1, COLS - col);
                self.clear_cells(row, col, col + n);
            }
            'S' => self.scroll_up_in_place(arg(params, 0, 1, ROWS)),
            'T' => self.scroll_down(arg(params, 0, 1, ROWS)),
            'm' => self.sgr(params),
            'r' => {
                let top = arg(params, 0, 1, ROWS) - 1;
                let bottom = arg(params, 1, u16::try_from(ROWS).unwrap_or(u16::MAX), ROWS) - 1;
                if top < bottom {
                    (self.top, self.bottom) = (top, bottom);
                    self.goto(0, 0);
                }
            }
            's' => self.saved = (row, col, self.pen),
            'u' => {
                let (r, c, pen) = self.saved;
                self.goto(r, c);
                self.pen = pen;
            }
            // 'n' (status report), 'c' (device attributes) and everything
            // else: deliberately no reply and no effect.
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if ignore || !intermediates.is_empty() {
            // Character-set designations (`ESC ( B`) etc.: ignored.
            return;
        }
        match byte {
            b'D' => self.linefeed(),
            b'E' => {
                self.col = 0;
                self.linefeed();
            }
            b'M' => self.reverse_index(),
            b'7' => self.saved = (self.row, self.col, self.pen),
            b'8' => {
                let (r, c, pen) = self.saved;
                self.goto(r, c);
                self.pen = pen;
            }
            b'c' => {
                // Full reset, keeping scrollback.
                let scrollback = std::mem::take(&mut self.scrollback);
                *self = Self::new();
                self.scrollback = scrollback;
            }
            _ => {}
        }
    }
}

/// The terminal: parser plus grid.
pub struct Term {
    parser: Parser,
    screen: Screen,
}

impl std::fmt::Debug for Term {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the contents (they can hold anything the device sent).
        f.debug_struct("Term").finish_non_exhaustive()
    }
}

impl Default for Term {
    fn default() -> Self {
        Self::new()
    }
}

impl Term {
    /// An empty terminal.
    #[must_use]
    pub fn new() -> Self {
        Self {
            parser: Parser::new(),
            screen: Screen::new(),
        }
    }

    /// Feed bytes received from the device.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.screen, bytes);
    }

    /// Row `r` (0-23) of the live screen.
    #[must_use]
    pub fn row(&self, r: usize) -> &[Cell] {
        let r = r.min(ROWS - 1);
        &self.screen.grid[r * COLS..(r + 1) * COLS]
    }

    /// The 24 rows shown when scrolled `back` lines into the scrollback (0 =
    /// the live screen). `back` is clamped to what scrollback holds.
    #[must_use]
    pub fn view(&self, back: usize) -> Vec<&[Cell]> {
        let sb = &self.screen.scrollback;
        let back = back.min(sb.len());
        let from_sb = sb.iter().skip(sb.len() - back).map(Vec::as_slice);
        from_sb
            .chain((0..ROWS).map(|r| self.row(r)))
            .take(ROWS)
            .collect()
    }

    /// Lines in scrollback.
    #[must_use]
    pub fn scrollback_len(&self) -> usize {
        self.screen.scrollback.len()
    }

    /// Cursor (row, column), or `None` while the device hides it.
    #[must_use]
    pub fn cursor(&self) -> Option<(usize, usize)> {
        self.screen
            .cursor_visible
            .then_some((self.screen.row, self.screen.col))
    }

    /// Whether the device rang the bell since the last call.
    pub fn take_bell(&mut self) -> bool {
        std::mem::take(&mut self.screen.bell)
    }

    /// Erase everything, scrollback and any half-parsed sequence included:
    /// on lock, the screen can hold config dumps. Cells are overwritten
    /// before the buffers are released.
    pub fn wipe(&mut self) {
        self.screen.grid.fill(Cell::BLANK);
        for line in &mut self.screen.scrollback {
            line.fill(Cell::BLANK);
        }
        self.screen = Screen::new();
        self.parser = Parser::new();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: &Term, r: usize) -> String {
        t.row(r)
            .iter()
            .map(|c| c.ch)
            .collect::<String>()
            .trim_end()
            .to_owned()
    }

    #[test]
    fn prints_wraps_and_scrolls_into_scrollback() {
        let mut t = Term::new();
        t.feed(b"Debian GNU/Linux 12 pve-03 ttyS0\r\n\r\npve-03 login: ");
        assert_eq!(text(&t, 0), "Debian GNU/Linux 12 pve-03 ttyS0");
        assert_eq!(text(&t, 2), "pve-03 login:");
        assert_eq!(t.cursor(), Some((2, 14)));

        let mut t = Term::new();
        t.feed(&[b'x'; COLS]);
        assert_eq!(t.cursor(), Some((0, COLS - 1)), "wrap is pending, not done");
        t.feed(b"y");
        assert_eq!((text(&t, 1), t.cursor()), ("y".into(), Some((1, 1))));

        let mut t = Term::new();
        for i in 0..ROWS + 5 {
            t.feed(format!("line {i}\r\n").as_bytes());
        }
        assert_eq!(t.scrollback_len(), 6);
        assert_eq!(text(&t, 0), "line 6");
        let back = t.view(6);
        assert_eq!(
            back[0].iter().map(|c| c.ch).collect::<String>().trim_end(),
            "line 0"
        );
    }

    #[test]
    fn cursor_erase_and_attributes() {
        let mut t = Term::new();
        t.feed(b"\x1b[2J\x1b[5;10Hhello\x1b[1;7m!\x1b[0m");
        assert_eq!(&text(&t, 4)[9..], "hello!");
        let bang = t.row(4)[14];
        assert!(bang.bold && bang.reverse);
        assert!(!t.row(4)[13].bold);
        t.feed(b"\x1b[5;12H\x1b[K");
        assert_eq!(&text(&t, 4)[9..], "he");
        t.feed(b"\x1b[?25l");
        assert_eq!(t.cursor(), None);
    }

    #[test]
    fn scroll_regions_insert_and_delete() {
        let mut t = Term::new();
        for i in 0..ROWS {
            t.feed(format!("\x1b[{};1H{i}", i + 1).as_bytes());
        }
        // Region rows 2-4 (1-based); delete one line at row 2.
        t.feed(b"\x1b[2;4r\x1b[2;1H\x1b[M");
        assert_eq!(
            (text(&t, 1), text(&t, 2), text(&t, 3)),
            ("2".into(), "3".into(), String::new())
        );
        assert_eq!(text(&t, 4), "4", "outside the region untouched");
        assert_eq!(
            t.scrollback_len(),
            0,
            "region scrolls never reach scrollback"
        );
    }

    #[test]
    fn queries_get_no_answer_and_osc_does_nothing() {
        let mut t = Term::new();
        // Cursor position report, device attributes, title, OSC 52 clipboard.
        t.feed(b"\x1b[6n\x1b[c\x1b]0;evil title\x07\x1b]52;c;cm0gLXJmIC8K\x07ok");
        assert_eq!(text(&t, 0), "ok");
        // `Term` has no way to send: the type itself has no output side.
    }

    #[test]
    fn huge_counts_are_clamped() {
        let mut t = Term::new();
        t.feed(
            b"\x1b[65535;65535H*\x1b[65535A\x1b[65535@\x1b[65535P\x1b[65535L\x1b[65535S\x1b[65535X",
        );
        assert!(t.cursor().is_some());
        t.feed(b"\x1b[999;1r\x1b[0;0r");
    }

    #[test]
    fn wipe_clears_screen_scrollback_and_parser_state() {
        let mut t = Term::new();
        for i in 0..40 {
            t.feed(format!("secret {i}\r\n").as_bytes());
        }
        t.feed(b"\x1b[3"); // half a sequence
        t.wipe();
        assert_eq!(t.scrollback_len(), 0);
        assert!((0..ROWS).all(|r| text(&t, r).is_empty()));
        t.feed(b"A");
        assert_eq!(text(&t, 0), "A", "no leftover sequence swallowed the A");
    }

    #[test]
    fn scrollback_is_capped() {
        let mut t = Term::new();
        t.feed(&b"\n".repeat(SCROLLBACK + ROWS + 50));
        assert_eq!(t.scrollback_len(), SCROLLBACK);
        assert_eq!(t.view(usize::MAX).len(), ROWS);
    }

    mod fuzz {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_output_never_panics_or_escapes_the_grid(
                chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..256), 0..16),
                back in any::<usize>(),
            ) {
                let mut t = Term::new();
                for c in &chunks {
                    t.feed(c);
                    if let Some((r, c)) = t.cursor() {
                        prop_assert!(r < ROWS && c < COLS);
                    }
                }
                prop_assert_eq!(t.view(back).len(), ROWS);
                prop_assert!(t.scrollback_len() <= SCROLLBACK);
            }

            #[test]
            fn escape_heavy_output_never_panics(
                parts in prop::collection::vec(
                    prop_oneof![
                        Just(b"\x1b[".to_vec()),
                        Just(b";".to_vec()),
                        Just(b"\x1b".to_vec()),
                        Just(b"?".to_vec()),
                        "[0-9]{1,6}".prop_map(String::into_bytes),
                        "[@A-Za-z`]".prop_map(String::into_bytes),
                        Just(b"\r\n\x08\t".to_vec()),
                    ],
                    0..200,
                ),
            ) {
                let mut t = Term::new();
                t.feed(&parts.concat());
                if let Some((r, c)) = t.cursor() {
                    prop_assert!(r < ROWS && c < COLS);
                }
            }
        }
    }
}
