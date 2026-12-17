//! Stable certificate view: relative Unix links or a recoverable complete-copy swap.
//!
//! Copy publication never overwrites four live files one by one. A prepared
//! sibling directory is exchanged using a retained previous directory, and the
//! catalog selection decides rollback/cleanup after interruption.
//!
//! TODO(AsterFs #4): evaluate published complete-directory replacement/recovery
//! mechanisms to remove duplicated platform mechanics. ACME still owns the selected
//! generation, catalog commit and rollback decision. Two renames are recoverable,
//! not a cross-platform atomic exchange; preserve that distinction in the public contract.
//! <https://github.com/AsterCommunity/AsterFs/issues/4>
use crate::issuance::{IssueRecord, read_journal};
use crate::issuance::{corrupt, file_error, io_error, read_private};
use crate::issuance::{data_dir, entry_data_dir, shown};
use crate::state_file::{self, ViewKind};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Reconcile the visible view against the catalog that actually survived a write.
pub(super) fn recover_selection(slot: &Path) -> Result<(), IssueError> {
    let config = crate::issuance::selection(slot)?;
    if slot.file_name() != Some(std::ffi::OsStr::new(config.cert.name.as_str())) {
        return Err(corrupt(
            data_dir(slot),
            slot.join("cert.toml"),
            StoreFile::Configuration,
            "the saved name does not match its directory",
        ));
    }
    let expected = match config.cert.in_use.as_ref() {
        Some(id) => crate::issuance::query::read(
            slot.parent().ok_or_else(|| {
                io_error(
                    data_dir(slot),
                    slot,
                    StoreFile::Catalog,
                    "the catalog has no parent",
                )
            })?,
            &aster_acme::storage::query::IssueQuery {
                name: Some(config.cert.name),
                operation_id: Some(id.clone()),
                ..aster_acme::storage::query::IssueQuery::default()
            },
        )?
        .into_iter()
        .find(|generation| &generation.record.operation_id == id)
        .map(|generation| generation.record.generation_name())
        .ok_or_else(|| crate::issuance::generation::missing_in_use(slot, id))
        .map(Some)?,
        None => None,
    };
    NATIVE.recover(slot, expected.as_deref())
}

const FILES: [&str; 4] = ["fullchain.pem", "cert.pem", "ca.pem", "private-key.pem"];
const MARKER: &str = ".generation";
const PREVIOUS: &str = ".in_use.previous";

pub(super) struct Publication {
    pub(super) kind: ViewKind,
}
pub(super) const NATIVE: Publication = Publication {
    kind: state_file::VIEW_KIND,
};

impl Publication {
    pub(super) fn publish(&self, slot: &Path, record: &IssueRecord) -> Result<(), IssueError> {
        let kind = self.kind;
        let data = data_dir(slot);
        let active = slot.join("in_use");
        if let Some(target) = self.target(&active)? {
            validate_generation(slot, &target, record)?;
        }
        let stage = slot.join(format!(".in_use-{}", record.operation_id));
        self.remove_empty_copy(&stage)?;
        if kind == ViewKind::Copy {
            recover_stage(data, &stage, &record.generation_name())?;
        } else if let Some(target) = self.target(&stage)? {
            if target != record.generation_name() {
                return Err(corrupt(
                    data,
                    &stage,
                    StoreFile::Marker,
                    "the staging marker names another generation",
                ));
            }
            self.remove(&stage)?;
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
}

impl Publication {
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
            // Reject unknown user content before moving or deleting a managed view.
            validate_entries(active)?;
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

fn recover_stage(data: &Path, stage: &Path, expected: &str) -> Result<(), IssueError> {
    if !stage.exists() {
        return Ok(());
    }
    crate::state_file::ensure_directory(stage).map_err(file_error(data, stage, StoreFile::View))?;
    validate_entries(stage)?;
    // Direct stage writes may leave a partial marker. Only a prefix of this
    // exact operation's generation is recoverable; unknown content stays intact.
    let marker = read_private(&stage.join(MARKER), 256).map_err(file_error(
        data,
        &stage.join(MARKER),
        StoreFile::Marker,
    ))?;
    if !expected.as_bytes().starts_with(&marker) {
        return Err(corrupt(
            data,
            stage.join(MARKER),
            StoreFile::Marker,
            "the staging marker names another generation",
        ));
    }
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
    fs::remove_dir(stage).map_err(|_| {
        io_error(
            data,
            stage,
            StoreFile::Marker,
            "cannot remove an incomplete staging directory",
        )
    })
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

fn validate_generation(slot: &Path, target: &str, record: &IssueRecord) -> Result<(), IssueError> {
    let previous = read_journal(&slot.join(target).join("operation.toml"))?;
    if previous.name != record.name || previous.generation_name() != target {
        return Err(corrupt(
            data_dir(slot),
            slot.join(target),
            StoreFile::View,
            "the view does not match its generation",
        ));
    }
    Ok(())
}

/// Repair a copy swap according to the last durable catalog selection. Read-only
/// inventory does not mutate it; the certificate lease serializes this recovery.
impl Publication {
    pub(super) fn recover(&self, slot: &Path, expected: Option<&str>) -> Result<(), IssueError> {
        if self.kind == ViewKind::Link {
            let active = slot.join("in_use");
            let actual = self.target(&active)?;
            if actual.as_deref() != expected {
                match expected {
                    Some(target) => {
                        let record = read_journal(&slot.join(target).join("operation.toml"))?;
                        if record.generation_name() != target {
                            return Err(corrupt(
                                data_dir(slot),
                                slot.join(target).join("operation.toml"),
                                StoreFile::Configuration,
                                "the selected generation does not match its journal",
                            ));
                        }
                        self.publish(slot, &record)?;
                    }
                    None => self.remove(&active)?,
                }
            }
            return Ok(());
        }
        self.remove_empty_copy(&slot.join(PREVIOUS))?;
        let active = slot.join("in_use");
        let backup = slot.join(PREVIOUS);
        let current = self.target(&active)?;
        let previous = self.target(&backup)?;
        match (current.as_deref(), previous.as_deref()) {
            (Some(current), Some(_)) if expected == Some(current) => self.remove(&backup)?,
            (current, Some(previous)) if expected == Some(previous) => {
                if current.is_some() {
                    self.remove(&active)?;
                }
                fs::rename(&backup, &active).map_err(|_| {
                    io_error(
                        data_dir(slot),
                        &backup,
                        StoreFile::View,
                        "cannot recover the previous view",
                    )
                })?;
            }
            (None, Some(_)) => {
                return Err(corrupt(
                    data_dir(slot),
                    &backup,
                    StoreFile::View,
                    "the previous view does not match the selection",
                ));
            }
            (Some(_), Some(_)) => {
                return Err(corrupt(
                    data_dir(slot),
                    &backup,
                    StoreFile::View,
                    "the view swap does not match the selection",
                ));
            }
            (Some(_), None) if expected.is_none() => self.remove(&active)?,
            _ => {}
        }
        state_file::sync_directory(slot).map_err(|_| {
            io_error(
                data_dir(slot),
                slot,
                StoreFile::View,
                "cannot sync the recovered view",
            )
        })
    }

    /// Whether the view shows `record` once [`Self::recover`] has run for it,
    /// decided without writing. A crash between publishing a view and
    /// committing the catalog leaves the view one generation ahead; recovery
    /// republishes any other link, or restores the retained copy.
    pub(super) fn matches_after_recovery(
        &self,
        slot: &Path,
        record: &IssueRecord,
    ) -> Result<bool, IssueError> {
        let expected = record.generation_name();
        let active = self.target(&slot.join("in_use"))?;
        match self.kind {
            ViewKind::Link => Ok(true),
            ViewKind::Copy
                if active.as_deref() != Some(expected.as_str())
                    && self.target(&slot.join(PREVIOUS))?.as_deref() == Some(expected.as_str()) =>
            {
                Ok(true)
            }
            ViewKind::Copy => self.matches(slot, record),
        }
    }

    pub(super) fn matches(&self, slot: &Path, record: &IssueRecord) -> Result<bool, IssueError> {
        let active = slot.join("in_use");
        if self.target(&active)?.as_deref() != Some(record.generation_name().as_str()) {
            return Ok(false);
        }
        if self.kind == ViewKind::Copy {
            for name in FILES {
                let expected = zeroize::Zeroizing::new(
                    read_private(&slot.join(record.generation_name()).join(name), 1024 * 1024)
                        .map_err(file_error(
                            data_dir(slot),
                            &slot.join(record.generation_name()).join(name),
                            StoreFile::Artifacts,
                        ))?,
                );
                let actual = zeroize::Zeroizing::new(
                    read_private(&active.join(name), 1024 * 1024).map_err(file_error(
                        data_dir(slot),
                        &active.join(name),
                        StoreFile::View,
                    ))?,
                );
                if *actual != *expected {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn target(&self, path: &Path) -> Result<Option<String>, IssueError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(io_error(
                    entry_data_dir(path),
                    path,
                    StoreFile::View,
                    "cannot inspect the view",
                ));
            }
        };
        let target = match self.kind {
            ViewKind::Link if metadata.file_type().is_symlink() => {
                fs::read_link(path).map_err(|_| {
                    io_error(
                        entry_data_dir(path),
                        path,
                        StoreFile::View,
                        "cannot inspect the link",
                    )
                })?
            }
            ViewKind::Copy if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                crate::state_file::ensure_directory(path).map_err(file_error(
                    entry_data_dir(path),
                    &path,
                    StoreFile::View,
                ))?;
                PathBuf::from(
                    String::from_utf8(read_private(&path.join(MARKER), 256).map_err(
                        file_error(entry_data_dir(path), &path.join(MARKER), StoreFile::Marker),
                    )?)
                    .map_err(|_| {
                        corrupt(
                            entry_data_dir(path),
                            path,
                            StoreFile::Marker,
                            "the copy marker is invalid",
                        )
                    })?,
                )
            }
            _ => {
                return Err(IssueError::from(CertStoreError::Unsafe {
                    file: StoreFile::View,
                    path: shown(entry_data_dir(path), path),
                }));
            }
        };
        let name = target.to_str().ok_or_else(|| {
            corrupt(
                entry_data_dir(path),
                path,
                StoreFile::View,
                "the view target is invalid",
            )
        })?;
        if target.is_absolute()
            || target.components().count() != 1
            || name == "."
            || name == ".."
            || name.contains(['/', '\\', ':'])
        {
            return Err(corrupt(
                entry_data_dir(path),
                path,
                StoreFile::View,
                "the view points outside managed generations",
            ));
        }
        Ok(Some(name.to_owned()))
    }
}

fn validate_entries(path: &Path) -> Result<(), IssueError> {
    for entry in fs::read_dir(path).map_err(|_| {
        io_error(
            entry_data_dir(path),
            path,
            StoreFile::View,
            "cannot inspect the copy",
        )
    })? {
        let entry = entry.map_err(|_| {
            io_error(
                entry_data_dir(path),
                path,
                StoreFile::View,
                "cannot inspect a copied file",
            )
        })?;
        let name = entry.file_name();
        if !name
            .to_str()
            .is_some_and(|name| name == MARKER || FILES.contains(&name))
        {
            return Err(corrupt(
                entry_data_dir(path),
                entry.path(),
                StoreFile::View,
                "contains files the store did not create",
            ));
        }
        let _bytes = zeroize::Zeroizing::new(read_private(&entry.path(), 1024 * 1024).map_err(
            file_error(entry_data_dir(path), entry.path(), StoreFile::View),
        )?);
    }
    Ok(())
}

impl Publication {
    // Only an empty, real reserved directory is safe without a generation marker.
    // Nonempty unmarked paths remain an error and are never recursively deleted.
    fn remove_empty_copy(&self, path: &Path) -> Result<(), IssueError> {
        if self.kind != ViewKind::Copy {
            return Ok(());
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                crate::state_file::ensure_directory(path).map_err(file_error(
                    entry_data_dir(path),
                    &path,
                    StoreFile::View,
                ))?;
                if fs::read_dir(path)
                    .map_err(|_| {
                        io_error(
                            entry_data_dir(path),
                            path,
                            StoreFile::View,
                            "cannot inspect an incomplete copy",
                        )
                    })?
                    .next()
                    .is_none()
                {
                    fs::remove_dir(path).map_err(|_| {
                        io_error(
                            entry_data_dir(path),
                            path,
                            StoreFile::View,
                            "cannot remove an empty incomplete copy",
                        )
                    })?;
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(io_error(
                    entry_data_dir(path),
                    path,
                    StoreFile::View,
                    "cannot inspect an incomplete copy",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn remove(&self, path: &Path) -> Result<(), IssueError> {
        if self.target(path)?.is_none() {
            return Ok(());
        }
        match self.kind {
            ViewKind::Link => fs::remove_file(path).map_err(|_| {
                io_error(
                    entry_data_dir(path),
                    path,
                    StoreFile::View,
                    "cannot remove the link",
                )
            }),
            ViewKind::Copy => {
                validate_entries(path)?;
                for name in FILES.into_iter().chain([MARKER]) {
                    match fs::remove_file(path.join(name)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(_) => {
                            return Err(io_error(
                                entry_data_dir(path),
                                path,
                                StoreFile::View,
                                "cannot remove a copied file",
                            ));
                        }
                    }
                }
                fs::remove_dir(path).map_err(|_| {
                    io_error(
                        entry_data_dir(path),
                        path,
                        StoreFile::View,
                        "cannot remove the copy directory",
                    )
                })
            }
        }
    }
}

#[cfg(test)]
mod tests;
