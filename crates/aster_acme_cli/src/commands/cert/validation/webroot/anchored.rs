//! Unix publication resolves the trusted root once and pins every child directory.
use crate::commands::cert::validation::webroot::{FileAction, failure, paths};
use aster_acme::challenge::ChallengeMaterial;
use aster_acme::issuance::IssueError;
use aster_acme::issuance::PublicationError;
use aster_acme_cli_storage::state_file::{self, public_directory::PublicDirectory};
use std::path::Path;

fn directory(root: &Path, create: bool) -> Result<PublicDirectory, IssueError> {
    PublicDirectory::open(root)
        .and_then(|root| root.child(".well-known", create))
        .and_then(|well_known| well_known.child("acme-challenge", create))
        .map_err(|error| failure(&root.join(".well-known/acme-challenge"), error))
}

pub(super) fn publish(
    root: &Path,
    operation: &str,
    requirement: &ChallengeMaterial,
) -> Result<FileAction, IssueError> {
    let (target, receipt_path, content) = paths(root, operation, requirement, true)?;
    let directory = directory(root, true)?;
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(IssueError::from(PublicationError::Webroot {
            detail: "invalid challenge filename".into(),
        }))?;
    let receipt = receipt_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(IssueError::from(PublicationError::Webroot {
            detail: "invalid receipt filename".into(),
        }))?;
    let stage = match directory.create(receipt, content.as_bytes()) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let (file, bytes) = directory
                .read(receipt)
                .map_err(|error| failure(&receipt_path, error))?
                .ok_or(IssueError::from(PublicationError::Webroot {
                    detail: "HTTP ownership record disappeared".into(),
                }))?;
            if bytes != content.as_bytes() {
                return Err(IssueError::from(PublicationError::Webroot {
                    detail: "HTTP ownership file changed; retain it for inspection".into(),
                }));
            }
            file
        }
        Err(e) => return Err(failure(&receipt_path, e)),
    };
    let created = match directory.link(receipt, name) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(failure(&target, e)),
    };
    let (file, bytes) = directory
        .read(name)
        .map_err(|error| failure(&target, error))?
        .ok_or(IssueError::from(PublicationError::Webroot {
            detail: "published HTTP challenge disappeared".into(),
        }))?;
    if bytes != content.as_bytes() {
        return Err(IssueError::from(PublicationError::Webroot {
            detail:
                "HTTP challenge path already contains different content; it was not overwritten"
                    .into(),
        }));
    }
    if !state_file::same_file(&stage, &file).map_err(|error| failure(&target, error))? {
        directory
            .remove_owned(receipt, &stage, content.as_bytes())
            .map_err(|error| failure(&receipt_path, error))?;
        return Ok(FileAction::Borrowed);
    }
    Ok(if created {
        FileAction::Published
    } else {
        FileAction::Reused
    })
}
pub(super) fn remove(
    root: &Path,
    operation: &str,
    requirement: &ChallengeMaterial,
) -> Result<FileAction, IssueError> {
    let (target, receipt_path, content) = paths(root, operation, requirement, false)?;
    let directory = directory(root, false)?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(IssueError::from(PublicationError::Webroot {
            detail: "invalid challenge filename".into(),
        }))?;
    let receipt = receipt_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(IssueError::from(PublicationError::Webroot {
            detail: "invalid receipt filename".into(),
        }))?;
    let Some((stage, bytes)) = directory
        .read(receipt)
        .map_err(|error| failure(&receipt_path, error))?
    else {
        return Ok(
            if directory
                .read(name)
                .map_err(|error| failure(&target, error))?
                .is_some()
            {
                FileAction::Retained
            } else {
                FileAction::Missing
            },
        );
    };
    if bytes != content.as_bytes() {
        return Err(IssueError::from(PublicationError::Webroot {
            detail: "HTTP publication changed; cleanup retained the files".into(),
        }));
    }
    let mut action = FileAction::Missing;
    if let Some((file, bytes)) = directory
        .read(name)
        .map_err(|error| failure(&target, error))?
    {
        if bytes != content.as_bytes() {
            return Err(IssueError::from(PublicationError::Webroot {
                detail: "HTTP challenge changed; cleanup retained the files".into(),
            }));
        }
        action = FileAction::Retained;
        if state_file::same_file(&stage, &file).map_err(|error| failure(&target, error))?
            && directory
                .remove_owned(name, &file, content.as_bytes())
                .map_err(|error| failure(&target, error))?
        {
            action = FileAction::Removed;
        }
    }
    directory
        .remove_owned(receipt, &stage, content.as_bytes())
        .map_err(|error| failure(&receipt_path, error))?;
    Ok(action)
}

pub(super) fn prepare(root: &Path) -> Result<(), IssueError> {
    directory(root, true).map(|_| ())
}
