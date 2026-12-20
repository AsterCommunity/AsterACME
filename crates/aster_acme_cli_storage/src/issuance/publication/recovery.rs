//! Restoring the visible view to the catalog selection after an interrupted
//! promotion, and settling the retained previous copy after a committed one.
use crate::issuance::publication::{PREVIOUS, Publication, ViewAction};
use crate::issuance::{corrupt, data_dir, io_error, read_journal};
use crate::state_file::{self, ViewKind};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::StoreFile;
use std::{fs, path::Path};

impl Publication {
    /// Execute one recovery view action. The recovery plan refuses conflicting
    /// topologies and verifies every view it will replace before this runs;
    /// remove and replace still prove ownership as they write.
    pub(in crate::issuance) fn restore(
        &self,
        slot: &Path,
        action: ViewAction,
        selected: Option<&str>,
    ) -> Result<(), IssueError> {
        let data = data_dir(slot);
        let active = slot.join("in_use");
        if self.kind == ViewKind::Link {
            match action {
                // The link already shows the selection; nothing to sync.
                ViewAction::Settled => return Ok(()),
                ViewAction::Withdraw => self.remove_interrupted(slot, &active)?,
                ViewAction::Republish => {
                    self.republish_journal(slot, selected.ok_or_else(unexpected_action)?)?;
                }
                // Copy-only actions never derive for a link view.
                ViewAction::SettlePrevious
                | ViewAction::RestorePrevious
                | ViewAction::InstallStaged => return Err(unexpected_action()),
            }
            return Ok(());
        }
        self.remove_empty_copy(&active)?;
        self.remove_empty_copy(&slot.join(PREVIOUS))?;
        let backup = slot.join(PREVIOUS);
        match action {
            ViewAction::Settled => {}
            ViewAction::Withdraw => self.remove_interrupted(slot, &active)?,
            ViewAction::SettlePrevious => self.remove_owned(slot, &backup)?,
            ViewAction::RestorePrevious => {
                self.remove_owned(slot, &active)?;
                fs::rename(&backup, &active).map_err(|_| {
                    io_error(
                        data,
                        &backup,
                        StoreFile::View,
                        "cannot recover the previous view",
                    )
                })?;
            }
            ViewAction::InstallStaged => {
                let expected = selected.ok_or_else(unexpected_action)?;
                let record = read_journal(&slot.join(expected).join("operation.toml"))?;
                let stage = slot.join(format!(".in_use-{}", record.operation_id));
                fs::rename(&stage, &active).map_err(|_| {
                    io_error(
                        data,
                        &stage,
                        StoreFile::View,
                        "cannot finish the staged view repair",
                    )
                })?;
                self.remove_owned(slot, &backup)?;
            }
            ViewAction::Republish => {
                self.republish_journal(slot, selected.ok_or_else(unexpected_action)?)?;
            }
        }
        state_file::sync_directory(slot).map_err(|_| {
            io_error(
                data,
                slot,
                StoreFile::View,
                "cannot sync the recovered view",
            )
        })
    }

    fn republish_journal(&self, slot: &Path, expected: &str) -> Result<(), IssueError> {
        let journal = slot.join(expected).join("operation.toml");
        let record = read_journal(&journal)?;
        if record.generation_name() != expected {
            return Err(corrupt(
                data_dir(slot),
                journal,
                StoreFile::Configuration,
                "the selected generation does not match its journal",
            ));
        }
        self.publish(slot, &record)
    }

    /// Remove a retained previous copy view and sync the certificate directory.
    pub(in crate::issuance) fn remove_previous(&self, slot: &Path) -> Result<(), IssueError> {
        if self.kind != ViewKind::Copy {
            return Ok(());
        }
        let data = data_dir(slot);
        let backup = slot.join(PREVIOUS);
        self.remove_empty_copy(&backup)?;
        self.remove_owned(slot, &backup)?;
        state_file::sync_directory(slot).map_err(|_| {
            io_error(
                data,
                slot,
                StoreFile::View,
                "cannot sync the recovered view",
            )
        })
    }
}

/// The plan never derives this action/argument combination; refuse it loudly
/// instead of guessing if one ever does.
fn unexpected_action() -> IssueError {
    IssueError::InvalidInput("promotion transition does not apply to the current state")
}
