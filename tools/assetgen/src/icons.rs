//! pocketops' icons: our own line drawings in the Tabler Icons style (no
//! Tabler files are copied), on a 24-unit grid, stroked with round caps and
//! joins. Generic glyphs only, never vendor logos.

use std::f32::consts::PI;

use tiny_skia::PathBuilder;

/// Stroke width in grid units (scaled with the icon).
pub const STROKE: f32 = 1.9;

/// Draws one icon's paths on the 24-unit grid.
pub type Draw = fn(&mut PathBuilder);

/// Every icon: its name (the constant is `ICON_<NAME>`) and drawing.
pub const ALL: &[(&str, Draw)] = &[
    ("server", server),
    ("pulse", pulse),
    ("bell", bell),
    ("wheel", wheel),
    ("plug", plug),
    ("terminal", terminal),
    ("gear", gear),
];

fn rrect(pb: &mut PathBuilder, left: f32, top: f32, width: f32, height: f32, radius: f32) {
    // Rounded rectangle from lines and quarter circles (as quads).
    let (right, bottom) = (left + width, top + height);
    pb.move_to(left + radius, top);
    pb.line_to(right - radius, top);
    pb.quad_to(right, top, right, top + radius);
    pb.line_to(right, bottom - radius);
    pb.quad_to(right, bottom, right - radius, bottom);
    pb.line_to(left + radius, bottom);
    pb.quad_to(left, bottom, left, bottom - radius);
    pb.line_to(left, top + radius);
    pb.quad_to(left, top, left + radius, top);
    pb.close();
}

fn circle(pb: &mut PathBuilder, cx: f32, cy: f32, r: f32) {
    arc(pb, cx, cy, r, 0.0, 2.0 * PI, true);
    pb.close();
}

/// An arc as short line segments (fine at icon sizes).
fn arc(pb: &mut PathBuilder, cx: f32, cy: f32, r: f32, a0: f32, a1: f32, start: bool) {
    let steps = 32;
    for i in 0..=steps {
        #[allow(clippy::cast_precision_loss)]
        let a = a0 + (a1 - a0) * i as f32 / steps as f32;
        let (x, y) = (cx + r * a.cos(), cy + r * a.sin());
        if i == 0 && start {
            pb.move_to(x, y);
        } else {
            pb.line_to(x, y);
        }
    }
}

fn line(pb: &mut PathBuilder, x0: f32, y0: f32, x1: f32, y1: f32) {
    pb.move_to(x0, y0);
    pb.line_to(x1, y1);
}

/// A tiny filled-looking dot: a very short stroke (round caps make it round).
fn dot(pb: &mut PathBuilder, x: f32, y: f32) {
    line(pb, x, y, x + 0.01, y);
}

/// Proxmox: a server, two stacked units.
fn server(pb: &mut PathBuilder) {
    rrect(pb, 3.0, 4.0, 18.0, 7.0, 2.0);
    rrect(pb, 3.0, 13.0, 18.0, 7.0, 2.0);
    dot(pb, 7.0, 7.5);
    dot(pb, 7.0, 16.5);
    line(pb, 11.0, 7.5, 17.0, 7.5);
    line(pb, 11.0, 16.5, 17.0, 16.5);
}

/// Uptime Kuma: a pulse line.
fn pulse(pb: &mut PathBuilder) {
    pb.move_to(2.0, 13.0);
    for (x, y) in [
        (7.0, 13.0),
        (9.5, 6.0),
        (13.0, 19.0),
        (15.5, 10.0),
        (17.0, 13.0),
        (22.0, 13.0),
    ] {
        pb.line_to(x, y);
    }
}

/// Alerts: a bell.
fn bell(pb: &mut PathBuilder) {
    pb.move_to(6.0, 17.0);
    pb.line_to(6.0, 11.0);
    arc(pb, 12.0, 11.0, 6.0, PI, 2.0 * PI, false);
    pb.line_to(18.0, 17.0);
    pb.line_to(20.0, 18.5);
    pb.line_to(4.0, 18.5);
    pb.close();
    arc(pb, 12.0, 19.5, 2.2, 0.0, PI, true);
    line(pb, 12.0, 3.0, 12.0, 5.0);
}

/// K8s: a ship's wheel.
fn wheel(pb: &mut PathBuilder) {
    circle(pb, 12.0, 12.0, 7.5);
    circle(pb, 12.0, 12.0, 2.2);
    for i in 0..7 {
        #[allow(clippy::cast_precision_loss)]
        let a = -PI / 2.0 + i as f32 * 2.0 * PI / 7.0;
        line(
            pb,
            12.0 + a.cos() * 2.2,
            12.0 + a.sin() * 2.2,
            12.0 + a.cos() * 10.0,
            12.0 + a.sin() * 10.0,
        );
    }
}

/// PORTCHECK: a plug with its cable.
fn plug(pb: &mut PathBuilder) {
    rrect(pb, 6.0, 7.0, 12.0, 7.0, 2.0);
    line(pb, 9.0, 3.0, 9.0, 7.0);
    line(pb, 15.0, 3.0, 15.0, 7.0);
    pb.move_to(12.0, 14.0);
    pb.line_to(12.0, 17.0);
    pb.quad_to(12.0, 21.0, 16.0, 21.0);
    pb.line_to(20.0, 21.0);
}

/// CONSOLE: a terminal window with a prompt.
fn terminal(pb: &mut PathBuilder) {
    rrect(pb, 2.5, 4.0, 19.0, 16.0, 2.5);
    pb.move_to(6.5, 9.0);
    pb.line_to(10.0, 12.0);
    pb.line_to(6.5, 15.0);
    line(pb, 12.0, 15.0, 17.0, 15.0);
}

/// Setup: a gear.
fn gear(pb: &mut PathBuilder) {
    for i in 0..16 {
        #[allow(clippy::cast_precision_loss)]
        let a = i as f32 * PI / 8.0;
        let r = if i % 2 == 1 { 7.0 } else { 9.5 };
        let (a0, a1) = (a - PI / 16.0, a + PI / 16.0);
        let p0 = (12.0 + a0.cos() * r, 12.0 + a0.sin() * r);
        if i == 0 {
            pb.move_to(p0.0, p0.1);
        } else {
            pb.line_to(p0.0, p0.1);
        }
        pb.line_to(12.0 + a1.cos() * r, 12.0 + a1.sin() * r);
    }
    pb.close();
    circle(pb, 12.0, 12.0, 3.0);
}
