//! `chisel-ext-example` (decision 0016 §10): the stock `chisel` command line with the example
//! extension registered through `chisel_rs::cli::run_with`, so `--extension example` turns it
//! on. A test binary, never published.
#![forbid(unsafe_code)]

use std::sync::Arc;

use chisel_ext_example::Example;
use chisel_rs::cli::{Registry, run_with};

fn main() -> std::process::ExitCode {
    run_with(Registry::new().register(Arc::new(Example::new())))
}
