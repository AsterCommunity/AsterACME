//! The test binary stands in for the CLI: it re-executes itself into the
//! ignored `prompt_worker` fixture instead of the hidden worker flag.
#[cfg(unix)]
use std::process::Command;

/// Test launch for [`crate::common::terminal::bounded::prompt`]; the payload
/// travels in the environment because libtest owns the argument list. Only
/// the Unix PTY fixture drives a real prompt.
#[cfg(unix)]
pub(crate) fn launch_test_worker(command: &mut Command, payload: &str) {
    command
        .args([
            "--exact",
            "common::terminal::bounded::tests::prompt_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("ASTER_ACME_TEST_PROMPT", payload);
}

#[test]
#[ignore = "bounded inquire subprocess fixture"]
fn prompt_worker() {
    let payload = std::env::var("ASTER_ACME_TEST_PROMPT").unwrap();
    let prompt = serde_json::from_str(&payload).unwrap();
    std::process::exit(i32::from(crate::common::terminal::bounded::worker(prompt)));
}
