//! Exit-code and conversion contract for `AppError`.

use super::*;
use std::io;

/// `ExitCode` has no `PartialEq`; its `Debug` output is compared instead.
fn code(c: ExitCode) -> String {
    format!("{c:?}")
}

#[test]
fn broken_pipe_io_error_maps_to_broken_pipe_and_exit_0() {
    let err = AppError::from(io::Error::from(io::ErrorKind::BrokenPipe));
    assert!(matches!(err, AppError::BrokenPipe));
    assert_eq!(code(err.exit_code()), code(ExitCode::from(0)));
}

#[test]
fn other_io_errors_map_to_io_and_exit_1() {
    let err = AppError::from(io::Error::from(io::ErrorKind::NotFound));
    assert!(matches!(err, AppError::Io(_)));
    assert_eq!(code(err.exit_code()), code(ExitCode::from(1)));
    assert!(err.to_string().starts_with("I/O error: "), "{err}");
}

#[test]
fn exit_codes_match_the_contract() {
    let cases = [
        (AppError::Runtime("x".into()), 1),
        (AppError::Usage("x".into()), 2),
        (AppError::Config("x".into()), 2),
        (AppError::ExhaustedTurns, 3),
        (AppError::ApprovalBlocked("x".into()), 5),
        (AppError::Cancelled, 130),
    ];
    for (err, n) in cases {
        assert_eq!(code(err.exit_code()), code(ExitCode::from(n)), "{err}");
    }
}

#[test]
fn code_comparison_can_tell_exit_codes_apart() {
    assert_ne!(code(ExitCode::from(0)), code(ExitCode::from(2)));
}
