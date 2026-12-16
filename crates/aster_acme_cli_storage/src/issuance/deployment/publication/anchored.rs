//! Unix publication stays relative to opened directories, never reopens by path.
use crate::issuance::IssueError;
use crate::issuance::deployment::publication::{
    ExpectedFile, inspect_destination, parent, path_error, verify_contents,
};
use aster_acme::storage::issuance::DeploymentStage;
use aster_acme::storage::issuance::{CertStoreError, StaleState};
use rustix::fs::{AtFlags, Mode, OFlags, fstat, open, openat, renameat, statat, unlinkat};
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Seek as _, SeekFrom},
    os::unix::fs::MetadataExt as _,
    path::Path,
};

pub(super) struct Temporary {
    directory: File,
    file: File,
    name: OsString,
    destination: OsString,
    committed: bool,
}

pub(super) struct Published {
    directory: File,
    file: File,
    destination: OsString,
    identity: rustix::fs::Stat,
}

impl Published {
    pub(super) fn verify(&self, path: &Path, expected: &ExpectedFile) -> Result<(), IssueError> {
        self.check_identity(path)?;
        // Retain the staged read/write handle so requested mode 000 or write-only
        // permissions do not prevent readback. The pathname must still identify it.
        let mut file = self
            .file
            .try_clone()
            .map_err(|error| path_error(DeploymentStage::Verify, path, &error))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|error| path_error(DeploymentStage::Verify, path, &error))?;
        verify_contents(file, expected, path)?;
        self.check_identity(path)
    }

    fn check_identity(&self, path: &Path) -> Result<(), IssueError> {
        inspect_destination(path)
            .map_err(|error| path_error(DeploymentStage::Verify, path, &error))?;
        let parent_metadata = fs::metadata(parent(path)?)
            .map_err(|error| path_error(DeploymentStage::Verify, path, &error))?;
        let opened = self
            .directory
            .metadata()
            .map_err(|error| path_error(DeploymentStage::Verify, path, &error))?;
        if (parent_metadata.dev(), parent_metadata.ino()) != (opened.dev(), opened.ino()) {
            return Err(IssueError::from(CertStoreError::Stale(
                StaleState::DeploymentDestination,
            )));
        }
        let stat = statat(
            &self.directory,
            &self.destination,
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| path_error(DeploymentStage::Verify, path, &error))?;
        if !rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file()
            || (stat.st_dev, stat.st_ino) != (self.identity.st_dev, self.identity.st_ino)
        {
            return Err(path_error(
                DeploymentStage::Verify,
                path,
                &"file identity changed",
            ));
        }
        Ok(())
    }
}

impl Temporary {
    pub(super) fn create(path: &Path) -> Result<Self, IssueError> {
        // Initial resolution requires trusted ancestors, as before. Open only
        // the final directory: the kernel needs search permission on ancestors,
        // not read permission. O_NOFOLLOW rejects replacement of the final
        // component with a symlink; all later IO stays on the retained handle.
        let resolved = fs::canonicalize(parent(path)?)
            .map_err(|error| path_error(DeploymentStage::Prepare, path, &error))?;
        let directory = File::from(
            open(
                &resolved,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)
            .map_err(|error| path_error(DeploymentStage::Prepare, path, &error))?,
        );
        let name = OsString::from(format!(
            ".aster-acme-deploy-{}",
            crate::issuance::new_operation_id()?
        ));
        let file = File::from(
            openat(
                &directory,
                &name,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(io::Error::from)
            .map_err(|error| path_error(DeploymentStage::Prepare, path, &error))?,
        );
        Ok(Self {
            directory,
            file,
            name,
            destination: path
                .file_name()
                .ok_or_else(|| {
                    IssueError::from(CertStoreError::InvalidDeployment(
                        "deployment destination has no filename".into(),
                    ))
                })?
                .into(),
            committed: false,
        })
    }

    pub(super) fn as_file(&self) -> &File {
        &self.file
    }
    pub(super) fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub(super) fn inspect(&self, path: &Path) -> Result<(), IssueError> {
        // Rechecking the configured path catches visible replacements early;
        // security comes from the retained descriptor, not this path check.
        inspect_destination(path)?;
        let current = fs::metadata(parent(path)?)
            .map_err(|error| path_error(DeploymentStage::Prepare, path, &error))?;
        let opened = self
            .directory
            .metadata()
            .map_err(|error| path_error(DeploymentStage::Prepare, path, &error))?;
        if (current.dev(), current.ino()) != (opened.dev(), opened.ino()) {
            return Err(IssueError::from(CertStoreError::Stale(
                StaleState::DeploymentDestination,
            )));
        }
        match statat(
            &self.directory,
            &self.destination,
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(stat) if rustix::fs::FileType::from_raw_mode(stat.st_mode).is_file() => Ok(()),
            Ok(_) => Err(IssueError::from(CertStoreError::InvalidDeployment(
                "deployment destination is not a regular file".into(),
            ))),
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(path_error(DeploymentStage::Prepare, path, &error)),
        }
    }

    pub(super) fn persist(mut self, path: &Path) -> Result<Published, IssueError> {
        let directory = self
            .directory
            .try_clone()
            .map_err(|error| path_error(DeploymentStage::Replace, path, &error))?;
        let file = self
            .file
            .try_clone()
            .map_err(|error| path_error(DeploymentStage::Replace, path, &error))?;
        let identity = fstat(&self.file)
            .map_err(|error| path_error(DeploymentStage::Replace, path, &error))?;
        renameat(
            &self.directory,
            &self.name,
            &self.directory,
            &self.destination,
        )
        .map_err(|error| path_error(DeploymentStage::Replace, path, &error))?;
        self.committed = true;
        self.directory.sync_all().map_err(|error| {
            path_error(
                DeploymentStage::Replace,
                path,
                &format_args!("cannot sync the parent directory: {error}"),
            )
        })?;
        Ok(Published {
            directory,
            file,
            destination: self.destination.clone(),
            identity,
        })
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.committed {
            // Even after the original pathname is replaced, remove only our
            // temporary entry in the originally opened directory.
            let _ = unlinkat(&self.directory, &self.name, AtFlags::empty());
        }
    }
}
