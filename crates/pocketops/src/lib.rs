//! The pocketops app: the state machine that ties config, secrets, sources,
//! screens and keys together ([`app`]), source reading ([`sources`]) and
//! `pocketops setup` over SSH ([`setup_cli`]) and on the device
//! ([`setup_device`]).
//! The Linux device shell (threads, framebuffer, keyboard) lives in
//! `main.rs`.

pub mod app;
#[cfg(unix)]
pub mod backlight;
pub mod handoff;
#[cfg(unix)]
pub mod setup_cli;
#[cfg(unix)]
pub mod setup_device;
#[cfg(unix)]
pub mod shell;
pub mod sources;
