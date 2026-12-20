//! Reading what a view currently shows, and cleaning empty leftovers.
use crate::issuance::publication::ownership::{CopiedRule, compare_copied_artifact};
use crate::issuance::publication::{FILES, MARKER, PREVIOUS, Publication};
use crate::issuance::{
    IssueError, IssueRecord, corrupt, data_dir, entry_data_dir, file_error, io_error, read_private,
    shown,
};
use crate::state_file::ViewKind;
use aster_acme::storage::issuance::{CertStoreError, StoreFile};
use std::{
    fs,
    path::{Path, PathBuf},
};

impl Publication {
    pub(in crate::issuance) fn matches(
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
                if !compare_copied_artifact(
                    CopiedRule::Equal,
                    data_dir(slot),
                    &slot.join(record.generation_name()),
                    active,
                    name,
                    "cannot be read or written",
                )? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(in crate::issuance) fn target(&self, path: &Path) -> Result<Option<String>, IssueError> {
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

    /// Observe a view target, treating an empty copy directory as absent.
    /// The reconciler removes the empty directory before acting on it.
    pub(in crate::issuance) fn view_target(
        &self,
        path: &Path,
    ) -> Result<Option<String>, IssueError> {
        if self.kind == ViewKind::Copy && self.empty_copy(path)? {
            return Ok(None);
        }
        self.target(path)
    }

    /// Remove empty active and previous copy directories before reconciliation.
    pub(in crate::issuance) fn clean_empty_views(&self, slot: &Path) -> Result<(), IssueError> {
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
    pub(super) fn remove_empty_copy(&self, path: &Path) -> Result<(), IssueError> {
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
}
