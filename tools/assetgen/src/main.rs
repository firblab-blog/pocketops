//! `assetgen`: rasterize the vendored font and pocketops' icons into the
//! alpha tables in `crates/pocketops-fb/src/assets/generated.rs`.
//!
//! A dev tool: nothing here runs on the device, and no shipped binary links
//! it. The output is deterministic (fixed order and formatting, no
//! timestamps), so CI can regenerate and compare.
//!
//! Usage (from anywhere in the workspace):
//!   cargo run -p assetgen             # rewrite generated.rs
//!   cargo run -p assetgen -- --check  # exit 1 if generated.rs is stale

mod icons;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use skrifa::instance::{LocationRef, Size};
use skrifa::outline::{DrawSettings, OutlinePen};
use skrifa::{FontRef, MetadataProvider};
use tiny_skia::{FillRule, Paint, PathBuilder, Pixmap, Transform};

/// One face to generate: the constant's name, the font file and the size.
struct FaceSpec {
    name: &'static str,
    file: &'static str,
    size_px: f32,
}

const FACES: &[FaceSpec] = &[
    FaceSpec {
        name: "SEMIBOLD_11",
        file: "JetBrainsMono-SemiBold.ttf",
        size_px: 11.0,
    },
    FaceSpec {
        name: "REGULAR_9",
        file: "JetBrainsMono-Regular.ttf",
        size_px: 9.0,
    },
    FaceSpec {
        name: "BOLD_9",
        file: "JetBrainsMono-Bold.ttf",
        size_px: 9.0,
    },
];

/// Icon size on HOME, in pixels.
const ICON_PX: f32 = 26.0;

/// The characters every face covers: printable ASCII and Latin-1.
fn charset() -> impl Iterator<Item = char> {
    // The ellipsis that ends cut text, and the key-hint arrows and return
    // sign; after Latin-1, keeping code point order (lookups binary-search).
    const EXTRA: [u32; 6] = [0x2026, 0x2190, 0x2191, 0x2192, 0x2193, 0x23CE];
    (0x20u32..=0x7E)
        .chain(0xA0..=0xFF)
        .chain(EXTRA)
        .filter_map(char::from_u32)
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Turns glyph outlines (pixels, y up) into a tiny-skia path (y down),
/// shifted so the glyph's box starts at the bitmap's top-left corner.
struct Outline {
    pb: PathBuilder,
    dx: f32,
    dy: f32,
}

impl Outline {
    fn p(&self, x: f32, y: f32) -> (f32, f32) {
        (x + self.dx, -y + self.dy)
    }
}

impl OutlinePen for Outline {
    fn move_to(&mut self, x: f32, y: f32) {
        let (x, y) = self.p(x, y);
        self.pb.move_to(x, y);
    }
    fn line_to(&mut self, x: f32, y: f32) {
        let (x, y) = self.p(x, y);
        self.pb.line_to(x, y);
    }
    fn quad_to(&mut self, x1: f32, y1: f32, x: f32, y: f32) {
        let (x1, y1) = self.p(x1, y1);
        let (x, y) = self.p(x, y);
        self.pb.quad_to(x1, y1, x, y);
    }
    fn curve_to(&mut self, x1: f32, y1: f32, x2: f32, y2: f32, x: f32, y: f32) {
        let (x1, y1) = self.p(x1, y1);
        let (x2, y2) = self.p(x2, y2);
        let (x, y) = self.p(x, y);
        self.pb.cubic_to(x1, y1, x2, y2, x, y);
    }
    fn close(&mut self) {
        self.pb.close();
    }
}

/// The alpha channel of a pixmap, row-major.
fn alpha(pm: &Pixmap) -> Vec<u8> {
    pm.pixels().iter().map(|p| p.alpha()).collect()
}

fn bytes(out: &mut String, a: &[u8]) {
    out.push('[');
    for (i, b) in a.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{b}");
    }
    out.push(']');
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn face(out: &mut String, spec: &FaceSpec) -> Result<(), String> {
    let path = root().join("assets/fonts").join(spec.file);
    let data = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let font = FontRef::new(&data).map_err(|e| format!("{}: {e}", spec.file))?;
    let size = Size::new(spec.size_px);
    let loc = LocationRef::default();
    let metrics = font.metrics(size, loc);
    let ascent = metrics.ascent.round() as u8;
    let line = (metrics.ascent - metrics.descent + metrics.leading).round() as u8;
    let charmap = font.charmap();
    let glyph_metrics = font.glyph_metrics(size, loc);
    let outlines = font.outline_glyphs();
    let _ = writeln!(
        out,
        "/// `JetBrains Mono {}`, {} px.\npub const {}: Face = Face {{ size_px: {}, ascent: {ascent}, line_height: {line}, glyphs: &[",
        spec.file
            .trim_start_matches("JetBrainsMono-")
            .trim_end_matches(".ttf"),
        spec.size_px,
        spec.name,
        spec.size_px as u8,
    );
    for ch in charset() {
        let Some(id) = charmap.map(ch) else {
            continue;
        };
        let advance = glyph_metrics.advance_width(id).unwrap_or(0.0).round() as u8;
        // The glyph's pixel box (ink only), with a 1 px margin for
        // anti-aliasing; an empty box (space) has no bitmap.
        let bounds = glyph_metrics
            .bounds(id)
            .filter(|b| b.x_max > b.x_min && b.y_max > b.y_min);
        let (w, h, x_off, y_off, a) = match bounds {
            Some(bb) => {
                let x0 = bb.x_min.floor() - 1.0;
                let x1 = bb.x_max.ceil() + 1.0;
                let y0 = bb.y_max.ceil() + 1.0; // top, y up
                let y1 = bb.y_min.floor() - 1.0;
                let w = (x1 - x0) as u32;
                let h = (y0 - y1) as u32;
                let mut o = Outline {
                    pb: PathBuilder::new(),
                    dx: -x0,
                    dy: y0,
                };
                if let Some(g) = outlines.get(id) {
                    g.draw(DrawSettings::unhinted(size, loc), &mut o)
                        .map_err(|e| format!("{ch:?}: {e}"))?;
                }
                let mut pm = Pixmap::new(w, h).ok_or("glyph pixmap")?;
                if let Some(p) = o.pb.finish() {
                    let mut paint = Paint::default();
                    paint.set_color_rgba8(255, 255, 255, 255);
                    paint.anti_alias = true;
                    pm.fill_path(&p, &paint, FillRule::Winding, Transform::identity(), None);
                }
                (w, h, x0 as i32, -(y0 as i32), alpha(&pm))
            }
            None => (0, 0, 0, 0, Vec::new()),
        };
        let _ = write!(
            out,
            "  Glyph {{ ch: {ch:?}, width: {w}, height: {h}, x_offset: {x_off}, y_offset: {y_off}, advance: {advance}, alpha: &"
        );
        bytes(out, &a);
        out.push_str(" },\n");
    }
    out.push_str("] };\n\n");
    Ok(())
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn icon(out: &mut String, name: &str, draw: icons::Draw) -> Result<(), String> {
    let size = ICON_PX as u32;
    let mut pm = Pixmap::new(size, size).ok_or("icon pixmap")?;
    let mut pb = PathBuilder::new();
    draw(&mut pb);
    let path = pb
        .finish()
        .ok_or_else(|| format!("icon {name}: empty path"))?;
    let mut paint = Paint::default();
    paint.set_color_rgba8(255, 255, 255, 255);
    paint.anti_alias = true;
    let stroke = tiny_skia::Stroke {
        width: icons::STROKE,
        line_cap: tiny_skia::LineCap::Round,
        line_join: tiny_skia::LineJoin::Round,
        ..tiny_skia::Stroke::default()
    };
    let k = ICON_PX / 24.0;
    pm.stroke_path(&path, &paint, &stroke, Transform::from_scale(k, k), None);
    let _ = write!(
        out,
        "/// The {} icon, {size} px.\npub const ICON_{}: Icon = Icon {{ size: {size}, alpha: &",
        name,
        name.to_uppercase()
    );
    bytes(out, &alpha(&pm));
    out.push_str(" };\n\n");
    Ok(())
}

fn generate() -> Result<String, String> {
    let mut out = String::from(
        "// @generated by tools/assetgen from assets/fonts and tools/assetgen/src/icons.rs.\n\
         // Do not edit: run `cargo run -p assetgen`. CI runs it with `--check`.\n\n\
         use super::{Face, Glyph, Icon};\n\n",
    );
    for spec in FACES {
        face(&mut out, spec)?;
    }
    for (name, draw) in icons::ALL {
        icon(&mut out, name, *draw)?;
    }
    Ok(out)
}

fn main() {
    let check = std::env::args().nth(1).as_deref() == Some("--check");
    let target = root().join("crates/pocketops-fb/src/assets/generated.rs");
    let text = match generate() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("assetgen: {e}");
            std::process::exit(2);
        }
    };
    if check {
        let current = std::fs::read_to_string(&target).unwrap_or_default();
        if current != text {
            eprintln!(
                "assetgen: {} is stale; run `cargo run -p assetgen`",
                target.display()
            );
            std::process::exit(1);
        }
        println!("assetgen: generated.rs is current");
    } else if let Err(e) = std::fs::write(&target, text) {
        eprintln!("assetgen: {}: {e}", target.display());
        std::process::exit(2);
    } else {
        println!("assetgen: wrote {}", target.display());
    }
}
