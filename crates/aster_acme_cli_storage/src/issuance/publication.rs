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
use crate::issuance::{data_dir, entry_data_dir, selection, shown, slot_name};
use crate::state_file::{self, ViewKind};
use aster_acme::issuance::IssueError;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use aster_acme_core::workflow::IssuancePhase;
use std::{
    fs,
    path::{Path, PathBuf},
};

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

impl Publication {
    /// Prove `path` is a view this store wrote for a generation of `slot`.
    ///
    /// A link names a generation whose journal belongs to this slot. A copy
    /// additionally holds only managed entries and its bytes equal that
    /// generation's artifacts. `None` means the entry is absent or an empty
    /// copy directory. Foreign or inconsistent content is an error.
    ///
    /// # Errors
    /// Rejects a view that is linked, unreadable, names no generation of this
    /// slot, or whose copy differs from its generation.
    pub(super) fn owned(
        &self,
        slot: &Path,
        path: &Path,
    ) -> Result<Option<IssueRecord>, IssueError> {
        let Some(target) = self.view_target(path)? else {
            return Ok(None);
        };
        let record = validate_generation(slot, &target, &slot_name(slot)?)?;
        if self.kind == ViewKind::Copy {
            validate_entries(path)?;
            if !self.matches(slot, &record, path)? {
                return Err(corrupt(
                    data_dir(slot),
                    path,
                    StoreFile::View,
                    "the view does not match its generation",
                ));
            }
        }
        Ok(Some(record))
    }

    /// Prove `path` is a view this store wrote and may remove, even when an
    /// interrupted removal left part of a copy behind.
    ///
    /// A link names a generation whose journal belongs to this slot. A copy
    /// holds only managed entries, and every artifact still present equals its
    /// generation's artifact; missing artifacts are allowed because removal
    /// deletes them one by one. `None` means the entry is absent or an empty
    /// copy directory. Foreign or inconsistent content is an error.
    pub(super) fn owned_for_removal(
        &self,
        slot: &Path,
        path: &Path,
    ) -> Result<Option<IssueRecord>, IssueError> {
        let Some(target) = self.view_target(path)? else {
            return Ok(None);
        };
        let record = validate_generation(slot, &target, &slot_name(slot)?)?;
        if self.kind == ViewKind::Copy {
            validate_entries(path)?;
            let generation = slot.join(record.generation_name());
            for name in FILES {
                let copied = path.join(name);
                match fs::symlink_metadata(&copied) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        return Err(io_error(
                            data_dir(slot),
                            &copied,
                            StoreFile::View,
                            "cannot inspect a copied file",
                        ));
                    }
                }
                let source = generation.join(name);
                let expected = zeroize::Zeroizing::new(
                    read_private(&source, 1024 * 1024).map_err(file_error(
                        data_dir(slot),
                        &source,
                        StoreFile::Artifacts,
                    ))?,
                );
                let actual = zeroize::Zeroizing::new(
                    read_private(&copied, 1024 * 1024).map_err(file_error(
                        data_dir(slot),
                        &copied,
                        StoreFile::View,
                    ))?,
                );
                if *actual != *expected {
                    return Err(corrupt(
                        data_dir(slot),
                        path,
                        StoreFile::View,
                        "the view does not match its generation",
                    ));
                }
            }
        }
        Ok(Some(record))
    }

    /// Remove a view after proving it belongs to a generation of this slot.
    fn remove_owned(&self, slot: &Path, path: &Path) -> Result<(), IssueError> {
        if self.owned_for_removal(slot, path)?.is_some() {
            self.remove(path)?;
        }
        Ok(())
    }

    /// Remove an unselected active view only when it is an interrupted promotion.
    fn remove_interrupted(&self, slot: &Path, path: &Path) -> Result<(), IssueError> {
        let Some(record) = self.owned_for_removal(slot, path)? else {
            return Ok(());
        };
        if record.phase != IssuancePhase::Downloading {
            return Err(corrupt(
                data_dir(slot),
                path,
                StoreFile::View,
                "the unselected view does not name an interrupted promotion",
            ));
        }
        self.remove(path)
    }

    /// Read-only half of recovering a leftover staging view: `publish` can
    /// replace it. Renewal previews run the same check before predicting that
    /// a view can be rebuilt.
    pub(super) fn validate_stage(
        &self,
        slot: &Path,
        stage: &Path,
        expected: &str,
    ) -> Result<(), IssueError> {
        let data = entry_data_dir(stage);
        match fs::symlink_metadata(stage) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => {
                return Err(io_error(
                    data,
                    stage,
                    StoreFile::View,
                    "cannot inspect the staging view",
                ));
            }
        }
        if self.kind == ViewKind::Link {
            return match self.target(stage)? {
                Some(target) if target != expected => Err(corrupt(
                    data,
                    stage,
                    StoreFile::Marker,
                    "the staging marker names another generation",
                )),
                _ => Ok(()),
            };
        }
        crate::state_file::ensure_directory(stage).map_err(file_error(
            data,
            stage,
            StoreFile::View,
        ))?;
        validate_stage_copy(data, slot, stage, expected)
    }

    /// Remove a validated staging directory so this operation can prepare it again.
    fn recover_stage(&self, slot: &Path, stage: &Path, expected: &str) -> Result<(), IssueError> {
        self.validate_stage(slot, stage, expected)?;
        let data = entry_data_dir(stage);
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

/// Validate a non-link staging copy that holds entries. The caller already
/// ensured the directory exists; an empty directory is recoverable.
fn validate_stage_copy(
    data: &Path,
    slot: &Path,
    stage: &Path,
    expected: &str,
) -> Result<(), IssueError> {
    // A crash after creating the staging directory leaves it empty; it holds
    // nothing this store did not create, so it is recoverable like a missing one.
    let mut entries = fs::read_dir(stage).map_err(|_| {
        io_error(
            data,
            stage,
            StoreFile::View,
            "cannot inspect an incomplete copy",
        )
    })?;
    if entries.next().is_none() {
        return Ok(());
    }
    validate_entries(stage)?;
    let marker_path = stage.join(MARKER);
    let marker = read_private(&marker_path, 256).map_err(file_error(
        data,
        &marker_path,
        StoreFile::Marker,
    ))?;
    if !expected.as_bytes().starts_with(&marker) {
        return Err(corrupt(
            data,
            marker_path,
            StoreFile::Marker,
            "the staging marker names another generation",
        ));
    }
    if marker != expected.as_bytes() {
        // A partial marker can only come from an interrupted marker write,
        // which happens before any artifact is copied. A partial marker
        // beside artifacts proves nothing about them.
        if FILES.iter().any(|name| stage.join(name).exists()) {
            return Err(corrupt(
                data,
                marker_path,
                StoreFile::Marker,
                "the staging marker names another generation",
            ));
        }
        return Ok(());
    }
    let generation = slot.join(expected);
    for name in FILES {
        validate_staged_artifact(data, &generation, stage, name)?;
    }
    Ok(())
}

/// A staged artifact, when present, must be a byte prefix of its source: a
/// direct stage write interrupted mid-file leaves a prefix, and anything else
/// is not proven to belong here.
fn validate_staged_artifact(
    data: &Path,
    generation: &Path,
    stage: &Path,
    name: &str,
) -> Result<(), IssueError> {
    let staged = stage.join(name);
    let actual = match fs::symlink_metadata(&staged) {
        Ok(_) => {
            zeroize::Zeroizing::new(read_private(&staged, 1024 * 1024).map_err(file_error(
                data,
                &staged,
                StoreFile::View,
            ))?)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(io_error(
                data,
                &staged,
                StoreFile::View,
                "cannot inspect a staged artifact",
            ));
        }
    };
    let source = generation.join(name);
    let expected =
        zeroize::Zeroizing::new(read_private(&source, 1024 * 1024).map_err(file_error(
            data,
            &source,
            StoreFile::Artifacts,
        ))?);
    if !expected.starts_with(&actual) {
        return Err(corrupt(
            data,
            staged,
            StoreFile::View,
            "the staging copy does not match its generation",
        ));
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

pub(super) fn validate_generation(
    slot: &Path,
    target: &str,
    name: &aster_acme::issuance::CertificateName,
) -> Result<IssueRecord, IssueError> {
    let record = read_journal(&slot.join(target).join("operation.toml"))?;
    if record.name != *name || record.generation_name() != target {
        return Err(corrupt(
            data_dir(slot),
            slot.join(target),
            StoreFile::View,
            "the view does not match its generation",
        ));
    }
    Ok(record)
}

impl Publication {
    /// Restore the visible view to the catalog selection after an interrupted
    /// promotion. Every removed or replaced view must first prove ownership
    /// through [`Self::owned`]; refusal cases are classified before this runs.
    pub(super) fn restore(&self, slot: &Path, expected: Option<&str>) -> Result<(), IssueError> {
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
    pub(super) fn remove_previous(&self, slot: &Path) -> Result<(), IssueError> {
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

    pub(super) fn matches(
        &self,
        slot: &Path,
        record: &IssueRecord,
        active: &Path,
    ) -> Result<bool, IssueError> {
        if self.view_target(active)?.as_deref() != Some(record.generation_name().as_str()) {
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

pub(super) fn validate_entries(path: &Path) -> Result<(), IssueError> {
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
    /// Observe a view target, treating an empty copy directory as absent.
    /// The reconciler removes the empty directory before acting on it.
    pub(super) fn view_target(&self, path: &Path) -> Result<Option<String>, IssueError> {
        if self.kind == ViewKind::Copy && self.empty_copy(path)? {
            return Ok(None);
        }
        self.target(path)
    }

    /// Remove empty active and previous copy directories before reconciliation.
    pub(super) fn clean_empty_views(&self, slot: &Path) -> Result<(), IssueError> {
        if self.kind == ViewKind::Copy {
            self.remove_empty_copy(&slot.join("in_use"))?;
            self.remove_empty_copy(&slot.join(PREVIOUS))?;
        }
        Ok(())
    }

    fn empty_copy(&self, path: &Path) -> Result<bool, IssueError> {
        if self.kind != ViewKind::Copy {
            return Ok(false);
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
                crate::state_file::ensure_directory(path).map_err(file_error(
                    entry_data_dir(path),
                    path,
                    StoreFile::View,
                ))?;
                let mut entries = fs::read_dir(path).map_err(|_| {
                    io_error(
                        entry_data_dir(path),
                        path,
                        StoreFile::View,
                        "cannot inspect an incomplete copy",
                    )
                })?;
                match entries.next() {
                    None => Ok(true),
                    Some(entry) => entry.map(|_| false).map_err(|_| {
                        io_error(
                            entry_data_dir(path),
                            path,
                            StoreFile::View,
                            "cannot inspect an incomplete copy",
                        )
                    }),
                }
            }
            Ok(_) => Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(io_error(
                entry_data_dir(path),
                path,
                StoreFile::View,
                "cannot inspect an incomplete copy",
            )),
        }
    }

    // Only an empty, real reserved directory is safe without a generation marker.
    // Nonempty unmarked paths remain an error and are never recursively deleted.
    fn remove_empty_copy(&self, path: &Path) -> Result<(), IssueError> {
        if self.empty_copy(path)? {
            fs::remove_dir(path).map_err(|_| {
                io_error(
                    entry_data_dir(path),
                    path,
                    StoreFile::View,
                    "cannot remove an empty incomplete copy",
                )
            })?;
        }
        Ok(())
    }

    pub(super) fn remove(&self, path: &Path) -> Result<(), IssueError> {
        if self.kind == ViewKind::Copy {
            self.remove_empty_copy(path)?;
        }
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
