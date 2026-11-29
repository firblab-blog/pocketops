//! Core of pocketops: configuration, data-source adapters and the normalized
//! state model that frontends render.
//!
//! This crate has no UI and no device dependencies, so everything in it can
//! be built and tested on any OS; `console` (serial ports) needs a Unix.

pub mod adapters;
pub mod config;
#[cfg(unix)]
pub mod console;
pub mod idle;
pub mod launcher;
pub mod model;
pub mod net;
pub mod portcheck;
pub mod promtext;
pub mod secrets;
pub mod setup;
pub mod unlock;
