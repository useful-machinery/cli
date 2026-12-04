//! The cells and modes produced by a candidate's terminal output.

use std::fmt;
use std::num::NonZeroU16;

use serde_json::{Value, json};

pub use vt100::{Cell, Color};

/// A snapshot of the visible grid, independent of how the terminal was drawn.
#[derive(Clone)]
pub struct Screen(vt100::Screen);

impl Screen {
    pub fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.0.size();
        (rows.get(), cols.get())
    }

    pub fn alternate(&self) -> bool {
        self.0.alternate_screen()
    }

    pub fn cursor_hidden(&self) -> bool {
        self.0.hide_cursor()
    }

    pub fn cell(&self, row: u16, col: u16) -> Option<&Cell> {
        self.0.cell(row, col)
    }

    pub fn rows(&self) -> impl Iterator<Item = String> + '_ {
        self.0.rows(0, self.size().1)
    }

    pub fn row(&self, row: u16) -> String {
        self.rows().nth(usize::from(row)).unwrap_or_default()
    }

    pub fn text(&self) -> String {
        self.0.contents()
    }

    pub fn contains(&self, text: &str) -> bool {
        self.rows().any(|row| row.contains(text))
    }

    /// The visible terminal state for an executable comparison transcript.
    pub fn transcript(&self) -> Value {
        let (rows, cols) = self.size();
        let rows: Vec<_> = (0..rows)
            .map(|row| {
                let mut runs = Vec::new();
                let mut style = CellStyle::default();
                let mut text = String::new();
                for cell in (0..cols).filter_map(|col| self.cell(row, col)) {
                    // The wide glyph in the preceding cell accounts for this column.
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let next_style = CellStyle::from(cell);
                    if next_style != style {
                        if !text.is_empty() {
                            runs.push(json!([style.transcript(), text]));
                            text.clear();
                        }
                        style = next_style;
                    }
                    if cell.has_contents() {
                        text.push_str(cell.contents());
                    } else {
                        text.push(' ');
                    }
                }
                let tail = if style == CellStyle::default() {
                    text.trim_end_matches(' ')
                } else {
                    &text
                };
                if !tail.is_empty() {
                    runs.push(json!([style.transcript(), tail]));
                }
                runs
            })
            .collect();
        json!({
            "size": self.size(),
            "alternate": self.alternate(),
            "cursorHidden": self.cursor_hidden(),
            "rows": rows,
        })
    }
}

impl fmt::Debug for Screen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{:?}, alternate: {}, cursor hidden: {}",
            self.size(),
            self.alternate(),
            self.cursor_hidden()
        )?;
        for (row, text) in self.rows().enumerate() {
            writeln!(f, "{row:>3} {text}")?;
        }
        Ok(())
    }
}

impl PartialEq for Screen {
    fn eq(&self, other: &Self) -> bool {
        let (rows, cols) = self.size();
        self.size() == other.size()
            && self.alternate() == other.alternate()
            && self.cursor_hidden() == other.cursor_hidden()
            && self.0.cursor_style() == other.0.cursor_style()
            && self.0.application_cursor() == other.0.application_cursor()
            && self.0.application_keypad() == other.0.application_keypad()
            && self.0.bracketed_paste() == other.0.bracketed_paste()
            && self.0.mouse_protocol_mode() == other.0.mouse_protocol_mode()
            && self.0.mouse_protocol_encoding() == other.0.mouse_protocol_encoding()
            && (0..rows).all(|row| {
                (0..cols).all(|col| same_cell(self.cell(row, col), other.cell(row, col)))
            })
    }
}

impl Eq for Screen {}

fn same_cell(left: Option<&Cell>, right: Option<&Cell>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => {
            let is_blank = |cell: &Cell| matches!(cell.contents(), "" | " ");
            left == right
                || (is_blank(left)
                    && is_blank(right)
                    && left.is_wide_continuation() == right.is_wide_continuation()
                    && CellStyle::from(left) == CellStyle::from(right))
        }
        (None, None) => true,
        _ => false,
    }
}

#[derive(Default, PartialEq, Eq)]
struct CellStyle {
    foreground: Color,
    background: Color,
    attributes: [bool; 5],
}

impl From<&Cell> for CellStyle {
    fn from(cell: &Cell) -> Self {
        Self {
            foreground: cell.fgcolor(),
            background: cell.bgcolor(),
            attributes: [
                cell.bold(),
                cell.dim(),
                cell.italic(),
                cell.underline(),
                cell.inverse(),
            ],
        }
    }
}

impl CellStyle {
    fn transcript(&self) -> Value {
        fn color(value: Color) -> Value {
            match value {
                Color::Default => json!("default"),
                Color::Idx(index) => json!(index),
                Color::Rgb(r, g, b) => json!(format!("#{r:02x}{g:02x}{b:02x}")),
            }
        }

        let attributes: Vec<_> = ["bold", "dim", "italic", "underline", "inverse"]
            .into_iter()
            .zip(self.attributes)
            .filter_map(|(name, present)| present.then_some(name))
            .collect();
        json!({
            "foreground": color(self.foreground),
            "background": color(self.background),
            "attributes": attributes,
        })
    }
}

#[derive(Default)]
struct ControlOutput {
    unhandled: Vec<String>,
    allow_underline_reset: bool,
    synchronized_screen: Option<Screen>,
    synchronized_updates: usize,
}

impl vt100::Callbacks for ControlOutput {
    fn unhandled_csi(
        &mut self,
        screen: &mut vt100::Screen,
        first: Option<u8>,
        second: Option<u8>,
        params: &[&[u16]],
        action: char,
    ) {
        match (first, second, params, action) {
            (Some(b'?'), None, [[2026]], 'h') => {
                self.synchronized_screen
                    .get_or_insert_with(|| Screen(screen.clone()));
                return;
            }
            (Some(b'?'), None, [[2026]], 'l') => {
                if self.synchronized_screen.take().is_some() {
                    self.synchronized_updates += 1;
                }
                return;
            }
            _ => {}
        }

        // The color-enabled CLI resets underline color. The grid has no underline
        // color state, so this observed reset does not change its cells.
        if self.allow_underline_reset
            && first.is_none()
            && second.is_none()
            && params == [&[59][..]]
            && action == 'm'
        {
            return;
        }
        self.unhandled.push(format!(
            "CSI {:?} {:?} {params:?} {action}",
            first.map(char::from),
            second.map(char::from)
        ));
    }

    fn unhandled_escape(
        &mut self,
        _: &mut vt100::Screen,
        first: Option<u8>,
        second: Option<u8>,
        action: u8,
    ) {
        self.unhandled.push(format!(
            "ESC {:?} {:?} {:?}",
            first.map(char::from),
            second.map(char::from),
            char::from(action)
        ));
    }

    fn unhandled_control(&mut self, _: &mut vt100::Screen, byte: u8) {
        self.unhandled.push(format!("control byte 0x{byte:02x}"));
    }

    fn unhandled_osc(&mut self, _: &mut vt100::Screen, params: &[&[u8]]) {
        self.unhandled.push(format!("OSC {params:?}"));
    }

    fn unhandled_char(&mut self, _: &mut vt100::Screen, character: char) {
        self.unhandled.push(format!("character {character:?}"));
    }
}

#[derive(Default)]
enum ControlSequence {
    #[default]
    Ground,
    Escape {
        adjacent: bool,
    },
    Csi {
        reset_suffix: Option<&'static [u8]>,
    },
}

enum ControlBoundary {
    Mode,
    UnderlineColorReset,
    UnsupportedEscape(u8),
}

impl ControlSequence {
    fn boundary(&mut self, byte: u8) -> Option<ControlBoundary> {
        let boundary = match (&*self, byte) {
            (Self::Escape { .. }, b'c') | (Self::Csi { .. }, b'h' | b'l') => {
                Some(ControlBoundary::Mode)
            }
            (
                Self::Csi {
                    reset_suffix: Some([]),
                },
                b'm',
            ) => Some(ControlBoundary::UnderlineColorReset),
            // vt100 has no callbacks for DCS, SOS, PM or APC strings.
            (Self::Escape { .. }, b'P' | b'X' | b'^' | b'_') => {
                Some(ControlBoundary::UnsupportedEscape(byte))
            }
            _ => None,
        };
        match (&mut *self, byte) {
            (_, 0x1b) => *self = Self::Escape { adjacent: true },
            (Self::Escape { adjacent }, b'[') => {
                *self = Self::Csi {
                    reset_suffix: adjacent.then_some(b"59"),
                }
            }
            (Self::Escape { adjacent }, 0x00..=0x17 | 0x19 | 0x1c..=0x1f | 0x7f) => {
                *adjacent = false;
            }
            (Self::Csi { reset_suffix }, 0x00..=0x17 | 0x19 | 0x1c..=0x3f | 0x7f) => {
                *reset_suffix = reset_suffix.and_then(|suffix| suffix.strip_prefix(&[byte]));
            }
            _ => *self = Self::Ground,
        }
        boundary
    }
}

/// An incremental terminal model shared by process tests and native fixtures.
pub struct TerminalModel {
    parser: vt100::Parser<ControlOutput>,
    control: ControlSequence,
    last_alternate: Option<Screen>,
    alternate_entries: usize,
}

impl TerminalModel {
    pub fn new(rows: u16, cols: u16) -> Self {
        Self {
            parser: vt100::Parser::new_with_callbacks(
                model_size(rows),
                model_size(cols),
                0,
                ControlOutput::default(),
            ),
            control: ControlSequence::default(),
            last_alternate: None,
            alternate_entries: 0,
        }
    }

    pub fn process(&mut self, bytes: &[u8]) {
        let mut start = 0;
        for (offset, &byte) in bytes.iter().enumerate() {
            let Some(boundary) = self.control.boundary(byte) else {
                continue;
            };
            self.parser.process(&bytes[start..offset]);
            let last_byte = &bytes[offset..=offset];
            match boundary {
                ControlBoundary::Mode => {
                    // Save the alternate grid just before it disappears, even
                    // when the primary-screen output follows in the same read.
                    let was_alternate = self.parser.screen().alternate_screen();
                    let before = was_alternate.then(|| self.live_screen());
                    self.parser.process(last_byte);
                    match (was_alternate, self.parser.screen().alternate_screen()) {
                        (false, true) => self.alternate_entries += 1,
                        (true, false) => self.last_alternate = before,
                        _ => {}
                    }
                }
                ControlBoundary::UnderlineColorReset => {
                    self.parser.callbacks_mut().allow_underline_reset = true;
                    self.parser.process(last_byte);
                    self.parser.callbacks_mut().allow_underline_reset = false;
                }
                ControlBoundary::UnsupportedEscape(action) => {
                    self.parser
                        .callbacks_mut()
                        .unhandled
                        .push(format!("ESC {:?}", char::from(action)));
                    self.parser.process(last_byte);
                }
            }
            start = offset + 1;
        }
        self.parser.process(&bytes[start..]);
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        // A zero size is sent to exercise the candidate's refusal. The model
        // still needs a nonzero grid for the candidate's restoration output.
        if let (Some(rows), Some(cols)) = (NonZeroU16::new(rows), NonZeroU16::new(cols)) {
            self.parser.set_size(rows, cols);
        }
    }

    pub fn screen(&self) -> Screen {
        self.parser
            .callbacks()
            .synchronized_screen
            .clone()
            .unwrap_or_else(|| self.live_screen())
    }

    fn live_screen(&self) -> Screen {
        Screen(self.parser.screen().clone())
    }

    /// Release the held screen after the last output, even if an update is open.
    pub fn finish_output(&mut self) {
        self.parser.callbacks_mut().synchronized_screen = None;
    }

    pub fn synchronized_updates(&self) -> usize {
        self.parser.callbacks().synchronized_updates
    }

    pub fn last_alternate(&self) -> Option<&Screen> {
        self.last_alternate.as_ref()
    }

    pub fn alternate_entries(&self) -> usize {
        self.alternate_entries
    }

    pub fn unhandled(&self) -> &[String] {
        &self.parser.callbacks().unhandled
    }
}

fn model_size(size: u16) -> NonZeroU16 {
    NonZeroU16::new(size).unwrap_or(NonZeroU16::MIN)
}
