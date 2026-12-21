//! Proving and removing views this store wrote, and validating staging copies.
use crate::issuance::publication::{FILES, MARKER, Publication};
use crate::issuance::{
    IssueError, IssueRecord, corrupt, data_dir, entry_data_dir, file_error, io_error, read_journal,
    read_private, shown, slot_name,
};
use crate::state_file::ViewKind;
use aster_acme::issuance::IssueLifecycle;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use std::{fs, path::Path};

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
    pub(in crate::issuance) fn owned(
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
    pub(in crate::issuance) fn owned_for_removal(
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
                if !compare_copied_artifact(
                    CopiedRule::EqualOrMissing,
                    data_dir(slot),
                    &generation,
                    path,
                    name,
                    "cannot inspect a copied file",
                )? {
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
    pub(super) fn remove_owned(&self, slot: &Path, path: &Path) -> Result<(), IssueError> {
        if self.owned_for_removal(slot, path)?.is_some() {
            self.remove(path)?;
        }
        Ok(())
    }

    /// Remove an unselected active view only when it is an interrupted promotion.
    pub(super) fn remove_interrupted(&self, slot: &Path, path: &Path) -> Result<(), IssueError> {
        let Some(record) = self.owned_for_removal(slot, path)? else {
            return Ok(());
        };
        if !matches!(record.lifecycle, IssueLifecycle::Promoting { .. }) {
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
    pub(in crate::issuance) fn validate_stage(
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

    pub(in crate::issuance) fn remove(&self, path: &Path) -> Result<(), IssueError> {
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

/// How a copied artifact must relate to its generation's bytes.
#[derive(Clone, Copy)]
pub(super) enum CopiedRule {
    /// The copy must be present and byte-equal.
    Equal,
    /// An absent copy is allowed; a present one must be byte-equal.
    EqualOrMissing,
    /// An absent copy is allowed; a present one must be a byte prefix of its
    /// source, as a stage write interrupted mid-file leaves.
    PrefixOrMissing,
}

/// Read one artifact copied into `copy` and compare it with the generation's
/// bytes. `Err` reports an unreadable file; `Ok(false)` reports a copy that
/// does not satisfy `rule`. Every read maps to its kind's store error, so the
/// rules differ only in what a missing or unequal copy means.
pub(super) fn compare_copied_artifact(
    rule: CopiedRule,
    data: &Path,
    generation: &Path,
    copy: &Path,
    name: &str,
    inspect: &'static str,
) -> Result<bool, IssueError> {
    let copied = copy.join(name);
    let actual = match fs::symlink_metadata(&copied) {
        Ok(_) => {
            zeroize::Zeroizing::new(read_private(&copied, 1024 * 1024).map_err(file_error(
                data,
                &copied,
                StoreFile::View,
            ))?)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => match rule {
            CopiedRule::Equal => {
                return Err(IssueError::from(CertStoreError::Missing {
                    file: StoreFile::View,
                    path: shown(data, &copied),
                }));
            }
            CopiedRule::EqualOrMissing | CopiedRule::PrefixOrMissing => return Ok(true),
        },
        Err(_) => return Err(io_error(data, &copied, StoreFile::View, inspect)),
    };
    let source = generation.join(name);
    let expected =
        zeroize::Zeroizing::new(read_private(&source, 1024 * 1024).map_err(file_error(
            data,
            &source,
            StoreFile::Artifacts,
        ))?);
    Ok(match rule {
        CopiedRule::Equal | CopiedRule::EqualOrMissing => *actual == *expected,
        CopiedRule::PrefixOrMissing => expected.starts_with(&actual),
    })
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
    if !compare_copied_artifact(
        CopiedRule::PrefixOrMissing,
        data,
        generation,
        stage,
        name,
        "cannot inspect a staged artifact",
    )? {
        return Err(corrupt(
            data,
            stage.join(name),
            StoreFile::View,
            "the staging copy does not match its generation",
        ));
    }
    Ok(())
}
