use std::io::{self, Write};
use std::process::ExitCode;

use oxidation_guard::{run_cli, SystemBackend};

fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = run_cli(&args, &SystemBackend);
    let stdout = io::stdout().lock().write_all(&result.stdout);
    let stderr = io::stderr().lock().write_all(&result.stderr);
    let exit_code = if result.exit_code == 0 && (stdout.is_err() || stderr.is_err()) {
        1
    } else {
        result.exit_code
    };
    ExitCode::from(exit_code)
}
