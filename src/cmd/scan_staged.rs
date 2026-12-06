//! `athena scan-staged`: fails when the staged diff of the current git repo holds a secret.

use std::io::Write;

use crate::error::AppError;
use crate::scanner;

/// Prints `clean` when nothing is found; otherwise the error names kinds and fingerprints only.
pub fn run() -> Result<(), AppError> {
    scanner::check_staged(&std::env::current_dir()?)?;
    writeln!(std::io::stdout(), "clean")?;
    Ok(())
}
