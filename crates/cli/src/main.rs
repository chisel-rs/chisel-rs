//! The `chisel` binary: `chisel server`, `chisel client` and `chisel mapping`, the stock
//! command line of [`chisel_rs::cli`], with no extension registered.

#![deny(unsafe_code)]

fn main() -> std::process::ExitCode {
    chisel_rs::cli::run()
}
