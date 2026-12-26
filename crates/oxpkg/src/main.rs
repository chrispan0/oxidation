//! Thin binary wrapper: all logic lives in the `oxpkg` library
//! crate (lib.rs) so the pure parsers are fuzzable; behaviour is
//! identical to the former binary-only crate.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, code) = oxpkg::run(&args);
    if !out.is_empty() {
        if code == 0 {
            println!("{out}");
        } else {
            eprintln!("{out}");
        }
    }
    ExitCode::from(code)
}
