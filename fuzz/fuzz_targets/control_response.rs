#![no_main]

chisel_rs_fuzz::fuzz_target!(|data: &[u8]| chisel_rs_fuzz::control_response(data));
