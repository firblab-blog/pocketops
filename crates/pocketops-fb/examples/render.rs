//! Render HOME (the launcher), KUMA, ALERTS, PROXMOX, K8S, PORTCHECK, CONSOLE, UNLOCK and SETUP with sample data to PNG files, for previewing the
//! UI on a desktop without the device.
//!
//! ```bash
//! cargo run -p pocketops-fb --example render            # → target/previews/
//! cargo run -p pocketops-fb --example render -- out/ 3  # custom dir, 3x scale
//! ```

use std::path::PathBuf;

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics_simulator::{OutputSettingsBuilder, SimulatorDisplay};
use pocketops_core::unlock::{Message, View};
use pocketops_fb::screens::Nav;
use pocketops_fb::screens::proxmox::{self as px, Data};
use pocketops_fb::screens::{alerts, console, k8s, kuma, portcheck};
use pocketops_fb::{HEIGHT, WIDTH, sample, screens};

fn save(
    display: &SimulatorDisplay<Rgb565>,
    path: &std::path::Path,
    settings: &embedded_graphics_simulator::OutputSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    display.to_rgb_output_image(settings).save_png(path)?;
    println!("wrote {}", path.display());
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let dir = PathBuf::from(args.next().unwrap_or_else(|| "target/previews".into()));
    let scale: u32 = args.next().map_or(Ok(2), |s| s.parse())?;
    std::fs::create_dir_all(&dir)?;
    let settings = OutputSettingsBuilder::new().scale(scale).build();

    let tiles = sample::launcher_tiles();
    let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
    let grid = pocketops_core::launcher::Grid::new(tiles.len(), 0);
    let summary = (
        pocketops_core::model::Health::Crit,
        "2 need attention: Kuma, Alerts",
    );
    screens::launcher::draw(&mut display, &tiles, grid, summary, None, "14:02")?;
    save(&display, &dir.join("home.png"), &settings)?;

    let status = sample::proxmox();
    for (state, navs) in [("nodes", &[][..]), ("guests", &[Nav::Enter][..])] {
        let view = navs
            .iter()
            .fold(px::View::default(), |v, n| v.on(*n, &status));
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        screens::proxmox::draw(&mut display, "14:02", Data::Ready(&status), &view, None)?;
        save(
            &display,
            &dir.join(format!("proxmox-{state}.png")),
            &settings,
        )?;
    }

    let firing = sample::alerts();
    for (state, navs) in [("list", &[][..]), ("detail", &[Nav::Enter][..])] {
        let view = navs
            .iter()
            .fold(alerts::View::default(), |v, n| v.on(*n, &firing));
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        let data = alerts::Data::Ready(&firing);
        alerts::draw(&mut display, "14:02", sample::ALERTS_NOW, data, &view, None)?;
        save(
            &display,
            &dir.join(format!("alerts-{state}.png")),
            &settings,
        )?;
    }

    let monitors = sample::kuma();
    for (state, navs) in [("list", &[][..]), ("detail", &[Nav::Enter][..])] {
        let view = navs
            .iter()
            .fold(kuma::View::default(), |v, n| v.on(*n, &monitors));
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        kuma::draw(
            &mut display,
            "14:02",
            kuma::Data::Ready(&monitors),
            view,
            None,
        )?;
        save(&display, &dir.join(format!("kuma-{state}.png")), &settings)?;
    }

    let rows = sample::k8s();
    let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
    k8s::draw(
        &mut display,
        "14:02",
        k8s::Data::Ready(&rows),
        k8s::View::default(),
        None,
    )?;
    save(&display, &dir.join("k8s.png"), &settings)?;

    for (state, report) in [
        ("problems", sample::portcheck()),
        ("ok", sample::portcheck_ok()),
    ] {
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        let view = portcheck::View::default();
        portcheck::draw(
            &mut display,
            "14:02",
            portcheck::Data::Ready(&report),
            &view,
            None,
        )?;
        save(
            &display,
            &dir.join(format!("portcheck-{state}.png")),
            &settings,
        )?;
    }

    console_and_unlock(&dir, &settings)
}

/// CONSOLE (both fits) and UNLOCK, split from `main` to keep it short.
fn console_and_unlock(
    dir: &std::path::Path,
    settings: &embedded_graphics_simulator::OutputSettings,
) -> Result<(), Box<dyn std::error::Error>> {
    let term = sample::console_term();
    for (state, fit) in [("zoom", console::Fit::Zoom), ("full", console::Fit::Full)] {
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        let data = console::Data::Open {
            term: &term,
            device: "/dev/ttyUSB0",
            baud: 115_200,
            waiting: pocketops_core::console::keys::Waiting::Nothing,
            tx: false,
        };
        console::draw(&mut display, "14:02", data, console::View { fit, back: 0 })?;
        save(
            &display,
            &dir.join(format!("console-{state}.png")),
            settings,
        )?;
    }

    for (state, message, wait) in [
        ("prompt", Message::Prompt, None),
        (
            "backoff",
            Message::Wrong { failures: 3 },
            Some(std::time::Duration::from_secs(5)),
        ),
    ] {
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        let view = View {
            typed: if wait.is_some() { 0 } else { 4 },
            message,
            wait,
        };
        screens::unlock::draw(&mut display, &view, "14:02")?;
        save(&display, &dir.join(format!("unlock-{state}.png")), settings)?;
    }

    for (name, q, editor, cursor) in sample::setup() {
        let mut display = SimulatorDisplay::<Rgb565>::new(Size::new(WIDTH, HEIGHT));
        screens::setup::draw(&mut display, &q, &editor, cursor)?;
        save(&display, &dir.join(format!("setup-{name}.png")), settings)?;
    }
    Ok(())
}
