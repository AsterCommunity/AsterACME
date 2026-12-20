//! Publishing a generation as the visible view, through a recoverable swap.
use crate::issuance::publication::{FILES, MARKER, PREVIOUS, Publication};
use crate::issuance::{
    IssueError, IssueRecord, data_dir, file_error, io_error, read_private, selection,
};
use crate::state_file::{self, ViewKind};
use aster_acme::storage::issuance::StoreFile;
use std::{fs, path::Path};

impl Publication {
    pub(in crate::issuance) fn publish(
        &self,
        slot: &Path,
        record: &IssueRecord,
    ) -> Result<(), IssueError> {
        let kind = self.kind;
        let data = data_dir(slot);
        let active = slot.join("in_use");
        self.remove_empty_copy(&active)?;
        self.remove_empty_copy(&slot.join(PREVIOUS))?;
        // Replacing the active view is only allowed when it is one this store
        // wrote for a managed generation; a foreign view is left untouched.
        let active_record = self.owned_for_removal(slot, &active)?;
        // Copy publication moves the active view to `.in_use.previous` as the
        // rollback copy. When that view is the catalog selection, it must be
        // complete before it is retained: a partial copy still proves removal
        // ownership but cannot restore the selected generation after a crash.
        if kind == ViewKind::Copy
            && let Some(record) = active_record
            && catalog_selects(slot, &record.operation_id)?
        {
            self.owned(slot, &active)?;
        }
        let stage = slot.join(format!(".in_use-{}", record.operation_id));
        self.remove_empty_copy(&stage)?;
        match kind {
            ViewKind::Copy => self.recover_stage(slot, &stage, &record.generation_name())?,
            ViewKind::Link => {
                self.validate_stage(slot, &stage, &record.generation_name())?;
                self.remove(&stage)?;
            }
        }
        match kind {
            ViewKind::Link => {
                state_file::create_view_link(Path::new(&record.generation_name()), &stage)
                    .map_err(|_| {
                        io_error(
                            data,
                            &stage,
                            StoreFile::View,
                            "cannot create the in_use certificate link",
                        )
                    })?;
                fs::rename(&stage, &active).map_err(|_| {
                    io_error(data, &stage, StoreFile::View, "cannot publish the link")
                })?;
            }
            ViewKind::Copy => {
                fs::create_dir(&stage).map_err(|_| {
                    io_error(data, &stage, StoreFile::View, "cannot prepare the view")
                })?;
                crate::state_file::prepare_directory(&stage).map_err(file_error(
                    data,
                    &stage,
                    StoreFile::View,
                ))?;
                write_stage(&stage.join(MARKER), record.generation_name().as_bytes()).map_err(
                    |_| io_error(data, &stage, StoreFile::View, "cannot identify the view"),
                )?;
                copy_artifacts(data, &slot.join(record.generation_name()), &stage)?;
                state_file::sync_directory(&stage).map_err(|_| {
                    io_error(
                        data,
                        &stage,
                        StoreFile::View,
                        "cannot sync the prepared view",
                    )
                })?;
                self.install_copy(data, slot, &stage, &active)?;
            }
        }
        state_file::sync_directory(slot)
            .map_err(|_| io_error(data, slot, StoreFile::View, "cannot sync the publication"))
    }

    /// Swap the prepared copy in, retaining the previous view until the swap is durable.
    fn install_copy(
        &self,
        data: &Path,
        slot: &Path,
        stage: &Path,
        active: &Path,
    ) -> Result<(), IssueError> {
        let backup = slot.join(PREVIOUS);
        if self.target(&backup)?.is_some() {
            return Err(io_error(
                data,
                &backup,
                StoreFile::View,
                "an unfinished view swap needs recovery",
            ));
        }
        if self.target(active)?.is_some() {
            fs::rename(active, &backup).map_err(|_| {
                io_error(
                    data,
                    active,
                    StoreFile::View,
                    "cannot retain the previous view",
                )
            })?;
            state_file::sync_directory(slot).map_err(|_| {
                io_error(data, slot, StoreFile::View, "cannot sync the previous view")
            })?;
        }
        if fs::rename(stage, active).is_err() {
            if self.target(&backup)?.is_some() {
                fs::rename(&backup, active).map_err(|_| {
                    io_error(
                        data,
                        &backup,
                        StoreFile::View,
                        "rolling back the view needs recovery",
                    )
                })?;
            }
            return Err(io_error(
                data,
                active,
                StoreFile::View,
                "cannot install the prepared view",
            ));
        }
        Ok(())
    }

    /// Remove a validated staging directory so this operation can prepare it again.
    fn recover_stage(&self, slot: &Path, stage: &Path, expected: &str) -> Result<(), IssueError> {
        self.validate_stage(slot, stage, expected)?;
        let data = crate::issuance::entry_data_dir(stage);
        for name in FILES.into_iter().chain([MARKER]) {
            match fs::remove_file(stage.join(name)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    return Err(io_error(
                        data,
                        stage.join(name),
                        StoreFile::Marker,
                        "cannot remove an incomplete staging file",
                    ));
                }
            }
        }
        match fs::remove_dir(stage) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(io_error(
                    data,
                    stage,
                    StoreFile::Marker,
                    "cannot remove an incomplete staging directory",
                ));
            }
        }
        Ok(())
    }
}

/// Write the generation's artifacts into the unpublished copy view.
fn copy_artifacts(data: &Path, generation: &Path, stage: &Path) -> Result<(), IssueError> {
    for name in FILES {
        let source = generation.join(name);
        let bytes =
            zeroize::Zeroizing::new(read_private(&source, 1024 * 1024).map_err(file_error(
                data,
                &source,
                StoreFile::Artifacts,
            ))?);
        write_stage(&stage.join(name), &bytes).map_err(|_| {
            io_error(
                data,
                stage,
                StoreFile::View,
                "cannot prepare view artifacts",
            )
        })?;
    }
    Ok(())
}

// The unpublished directory is private and contains only deterministic names.
// A crash leaves a bounded partial file, not an unrecognizable random temp.
fn write_stage(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Whether `cert.toml` currently selects `operation_id` as `in_use`.
fn catalog_selects(slot: &Path, operation_id: &str) -> Result<bool, IssueError> {
    let config_path = slot.join("cert.toml");
    match fs::symlink_metadata(&config_path) {
        Ok(_) => Ok(selection(slot)?.cert.in_use.as_deref() == Some(operation_id)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(io_error(
            data_dir(slot),
            &config_path,
            StoreFile::Configuration,
            "cannot inspect the certificate configuration",
        )),
    }
}
