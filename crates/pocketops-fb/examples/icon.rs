//! Write the launcher icon (`pocketops_fb::icon`) as PNG.
//!
//! ```bash
//! cargo run -p pocketops-fb --example icon -- packaging/pocketops.png
//! ```

fn main() -> std::io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "pocketops.png".into());
    std::fs::write(&path, pocketops_fb::icon::png())?;
    println!("wrote {path}");
    Ok(())
}
