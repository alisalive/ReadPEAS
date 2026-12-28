//! ReadPEAS — parse LinPEAS/WinPEAS output and surface privilege-escalation findings.
//!
//! This is a memory-safe Rust rewrite of the original Python tool. It performs
//! no network access, executes no commands and spawns no subprocesses: it only
//! reads text (file or stdin), analyzes it and prints suggestions.

#![forbid(unsafe_code)]

pub mod extractor;
pub mod input;
pub mod mapping;
pub mod markdown;
pub mod model;
pub mod modules;
pub mod parser;
pub mod postprocess;
pub mod priority;
pub mod sarif;
pub mod terminal;
pub mod util;

/// Crate version shown in --version, JSON and SARIF output.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
