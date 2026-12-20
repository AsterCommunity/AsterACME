//! Restoring the visible view to the catalog selection after an interrupted
//! promotion, and settling the retained previous copy after a committed one.
use crate::issuance::publication::{PREVIOUS, Publication};
use crate::issuance::{corrupt, data_dir, io_error, read_journal};
use crate::state_file::{self, ViewKind};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::StoreFile;
use std::{fs, path::Path};

impl Publication {
    /// Restore the visible view to the catalog selection after an interrupted
    /// promotion. Every removed or replaced view must first prove ownership
    /// through [`Self::owned`]; refusal cases are classified before this runs.
    pub(in crate::issuance) fn restore(
        &self,
        slot: &Path,
        expected: Option<&str>,
    ) -> Result<(), IssueError> {
        let data = data_dir(slot);
        let active = slot.join("in_use");
        if self.kind == ViewKind::Link {
            let actual = self.target(&active)?;
            if actual.as_deref() != expected {
                match expected {
                    Some(target) => self.republish_journal(slot, target)?,
                    None => self.remove_interrupted(slot, &active)?,
                }
            }
            return Ok(());
        }
        self.remove_empty_copy(&active)?;
        self.remove_empty_copy(&slot.join(PREVIOUS))?;
        let backup = slot.join(PREVIOUS);
        let current = self.target(&active)?;
        let previous = self.target(&backup)?;
        match (expected, current.as_deref(), previous.as_deref()) {
            (Some(selected), None, Some(previous)) if previous != selected => {
                let record = read_journal(&slot.join(selected).join("operation.toml"))?;
                let stage = slot.join(format!(".in_use-{}", record.operation_id));
                if self
                    .owned(slot, &stage)?
                    .is_none_or(|staged| staged.generation_name() != selected)
                {
                    return Err(corrupt(
                        data,
                        &backup,
                        StoreFile::View,
                        "the previous view does not match the selection",
                    ));
                }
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
            (Some(selected), Some(current), Some(_)) if current == selected => {
                self.remove_owned(slot, &backup)?;
            }
            (Some(selected), current, Some(previous)) if previous == selected => {
                if current.is_some() {
                    self.remove_owned(slot, &active)?;
                }
                fs::rename(&backup, &active).map_err(|_| {
                    io_error(
                        data,
                        &backup,
                        StoreFile::View,
                        "cannot recover the previous view",
                    )
                })?;
            }
            (Some(selected), current, None) if current != Some(selected) => {
                self.republish_journal(slot, selected)?;
            }
            (_, None, Some(_)) => {
                return Err(corrupt(
                    data,
                    &backup,
                    StoreFile::View,
                    "the previous view does not match the selection",
                ));
            }
            (_, Some(_), Some(_)) => {
                return Err(corrupt(
                    data,
                    &backup,
                    StoreFile::View,
                    "the view swap does not match the selection",
                ));
            }
            (None, Some(_), None) => self.remove_interrupted(slot, &active)?,
            _ => {}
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
