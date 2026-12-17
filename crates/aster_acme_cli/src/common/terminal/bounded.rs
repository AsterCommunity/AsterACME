//! Bound inquire's blocking input by owning a killable, reaped prompt process.
//! Only display labels cross this local boundary; no keys or account state do.
use crate::common::{session::OutputSession, terminal};
use aster_acme::{
    issuance::{InteractionPurpose, IssueError},
    solver::ExecutionContext,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    process::{Child, Command, ExitCode, Stdio},
    time::Duration,
};

const WORKER: &str = "--__aster-acme-terminal";

#[derive(Serialize, Deserialize)]
pub(crate) enum Prompt {
    Select {
        message: String,
        choices: Vec<String>,
    },
    Confirm {
        message: String,
    },
}

/// Executed before the public CLI parser; owns no runtime, store or leases.
pub(crate) fn worker_entry() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(WORKER)) {
        return None;
    }
    if !terminal::interactive(false) {
        return Some(ExitCode::FAILURE);
    }
    let code = args
        .next()
        .and_then(|value| value.into_string().ok())
        .filter(|value| value.len() <= 16384)
        .and_then(|value| serde_json::from_str::<Prompt>(&value).ok())
        .map_or(3, worker);
    Some(ExitCode::from(code))
}

fn worker(prompt: Prompt) -> u8 {
    let output = OutputSession::new(false);
    match prompt {
        Prompt::Select { message, choices } => {
            match terminal::select_index_or_back(&message, &choices, 0, &output) {
                Ok(Some(index)) => u8::try_from(index)
                    .ok()
                    .and_then(|index| index.checked_add(10))
                    .unwrap_or(3),
                Ok(None) => 2,
                Err(error) if error.is::<terminal::Canceled>() => 2,
                Err(_) => 3,
            }
        }
        Prompt::Confirm { message } => match terminal::confirm_value(&message, false, &output) {
            Ok(answer) => 10 + u8::from(answer),
            Err(error) if error.is::<terminal::Canceled>() => 2,
            Err(_) => 3,
        },
    }
}

struct PromptChild(Child);
impl Drop for PromptChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct TerminalGuard(bool);
impl TerminalGuard {
    fn restore(&mut self) -> io::Result<()> {
        let display = crossterm::execute!(
            io::stderr(),
            crossterm::event::DisableBracketedPaste,
            crossterm::cursor::Show
        );
        if self.0 {
            crossterm::terminal::disable_raw_mode()?;
            self.0 = false;
        }
        display
    }
}
impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

fn error(purpose: InteractionPurpose, error: &io::Error) -> IssueError {
    IssueError::Interaction {
        purpose,
        detail: format!("terminal failed: {error}"),
    }
}

/// Arguments that make a child process run the prompt worker for `payload`.
pub(crate) type Launch = fn(&mut Command, &str);

/// Production launch: the CLI re-executes itself with the hidden worker flag,
/// which [`worker_entry`] handles before the public parser.
pub(crate) fn launch_worker(command: &mut Command, payload: &str) {
    command.arg(WORKER).arg(payload);
}

/// Return the stable option index, or 0/1 for a boolean question.
pub(crate) fn prompt(
    launch: Launch,
    purpose: InteractionPurpose,
    prompt: &Prompt,
    output: &OutputSession,
    execution: &ExecutionContext,
) -> Result<usize, IssueError> {
    execution.check()?;
    let payload = serde_json::to_string(prompt).map_err(|_| IssueError::Interaction {
        purpose,
        detail: "cannot encode terminal prompt".into(),
    })?;
    if payload.len() > 16384 {
        return Err(IssueError::Interaction {
            purpose,
            detail: "terminal prompt exceeds its size limit".into(),
        });
    }
    output.interaction_started();
    let restore_raw =
        !crossterm::terminal::is_raw_mode_enabled().map_err(|cause| error(purpose, &cause))?;
    if restore_raw {
        crossterm::terminal::enable_raw_mode().map_err(|cause| error(purpose, &cause))?;
    }
    let mut terminal = TerminalGuard(restore_raw);
    let result = run_child(launch, purpose, &payload, execution);
    terminal.restore().map_err(|cause| error(purpose, &cause))?;
    result
}

fn run_child(
    launch: Launch,
    purpose: InteractionPurpose,
    payload: &str,
    execution: &ExecutionContext,
) -> Result<usize, IssueError> {
    let mut command =
        Command::new(std::env::current_exe().map_err(|cause| error(purpose, &cause))?);
    launch(&mut command, payload);
    let mut child = PromptChild(
        command
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|cause| error(purpose, &cause))?,
    );
    let result = wait_for_prompt(purpose, &mut child.0, execution);
    // Reap before the caller restores terminal state, including error paths.
    if child
        .0
        .try_wait()
        .map_err(|cause| error(purpose, &cause))?
        .is_none()
    {
        child.0.kill().map_err(|cause| error(purpose, &cause))?;
        child.0.wait().map_err(|cause| error(purpose, &cause))?;
    }
    result
}

fn wait_for_prompt(
    purpose: InteractionPurpose,
    child: &mut Child,
    execution: &ExecutionContext,
) -> Result<usize, IssueError> {
    loop {
        execution.check()?;
        if let Some(status) = child.try_wait().map_err(|cause| error(purpose, &cause))? {
            execution.check()?;
            return match status.code() {
                Some(2) => Err(IssueError::Cancelled),
                Some(code @ 10..=249) => {
                    usize::try_from(code - 10).map_err(|_| IssueError::Interaction {
                        purpose,
                        detail: "invalid terminal selection".into(),
                    })
                }
                _ => Err(IssueError::Interaction {
                    purpose,
                    detail: "prompt process failed".into(),
                }),
            };
        }
        let now = std::time::Instant::now();
        std::thread::sleep(
            execution
                .deadline
                .at_most(now + Duration::from_millis(25))
                .saturating_duration_since(now),
        );
    }
}

#[cfg(test)]
pub(crate) mod tests;
