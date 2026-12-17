//! Advisory TXT report rendering; resolver and budget are owned by the library.
use crate::commands::cert::progress::Progress;
use crate::common::output::MessageKind;
use aster_acme::issuance::PublicationError;
use aster_acme::{
    issuance::{IssueError, ValidationRequirement},
    precheck::Runner,
    solver::ExecutionContext,
};
use aster_acme_validation::{resolver::InitializationError, txt::Txt};

pub(in crate::commands::cert) async fn run(
    requirements: &[ValidationRequirement],
    execution: &ExecutionContext,
    progress: &Progress,
) -> Result<(), IssueError> {
    execution.check().map_err(IssueError::from)?;
    progress.output.progress(
        MessageKind::Info,
        &format!(
            "Checking local DNS visibility (advisory, up to {} seconds)",
            Runner::default().timeout().as_secs()
        ),
    );
    observe(Txt::system(), requirements, execution, progress).await
}

// Accept a constructed checker so initialization-failure policy is independently testable.
async fn observe(
    check: Result<Txt, InitializationError>,
    requirements: &[ValidationRequirement],
    execution: &ExecutionContext,
    progress: &Progress,
) -> Result<(), IssueError> {
    execution.check().map_err(IssueError::from)?;
    let check = match check {
        Ok(check) => check,
        Err(error) => {
            progress.output.progress(
                MessageKind::Warning,
                &format!(
                    "Local DNS precheck unavailable: {}; continuing to CA validation",
                    crate::common::output::safe(&error.to_string()),
                ),
            );
            return Ok(());
        }
    };
    let report = Runner::default()
        .run(&check, requirements, execution)
        .await
        .map_err(|error| match error {
            aster_acme::precheck::Error::Interrupted => execution
                .check()
                .map_or_else(IssueError::from, |()| IssueError::Cancelled),
            aster_acme::precheck::Error::InvalidBudget => {
                IssueError::from(PublicationError::Configuration {
                    field: "precheck timeout",
                    detail: "invalid DNS precheck budget",
                })
            }
        })?;
    if report
        .observations
        .iter()
        .all(|item| matches!(item.result, Ok(true)))
    {
        progress.output.progress(
            MessageKind::Success,
            "Required TXT values are visible through the local DNS resolver",
        );
    } else {
        progress.output.progress(MessageKind::Warning, "Local DNS precheck did not confirm all TXT values (missing, resolver error or timeout); continuing to CA validation");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
