//! Platforms without descriptor-relative replacement require trusted parents.
use crate::issuance::deployment::publication::{
    ExpectedFile, inspect_destination, parent, path_error, verify_contents,
};
use aster_acme::storage::issuance::{CertStoreError, DeploymentStage};
use std::{fs::File, path::Path};

pub(super) struct Temporary(tempfile::NamedTempFile);

pub(super) struct Published(File);
impl Published {
    pub(super) fn verify(
        &self,
        path: &Path,
        expected: &ExpectedFile,
    ) -> Result<(), CertStoreError> {
        inspect_destination(path).map_err(|error| {
            path_error(
                DeploymentStage::Verify,
                path,
                &format_args!("verification: {error}"),
            )
        })?;
        let file = self.reopen_same(path)?;
        verify_contents(file, expected, path)?;
        self.reopen_same(path).map(|_| ())
    }

    fn reopen_same(&self, path: &Path) -> Result<File, CertStoreError> {
        let file = crate::state_file::open_regular(path).map_err(|error| {
            path_error(
                DeploymentStage::Verify,
                path,
                &format_args!("verification open: {error}"),
            )
        })?;
        if !crate::state_file::same_file(&self.0, &file).map_err(|error| {
            path_error(
                DeploymentStage::Verify,
                path,
                &format_args!("verification identity: {error}"),
            )
        })? {
            return Err(path_error(
                DeploymentStage::Verify,
                path,
                &"file identity changed",
            ));
        }
        Ok(file)
    }
}
impl Temporary {
    pub(super) fn create(path: &Path) -> Result<Self, CertStoreError> {
        tempfile::Builder::new()
            .prefix(".aster-acme-deploy-")
            .tempfile_in(parent(path)?)
            .map(Self)
            .map_err(|error| {
                path_error(
                    DeploymentStage::Prepare,
                    path,
                    &format_args!("stage file: {error}"),
                )
            })
    }
    pub(super) fn as_file(&self) -> &File {
        self.0.as_file()
    }
    pub(super) fn as_file_mut(&mut self) -> &mut File {
        self.0.as_file_mut()
    }
    pub(super) fn inspect(&self, path: &Path) -> Result<(), CertStoreError> {
        // Same-directory staging is required for replacement without a
        // cross-filesystem copy. Check the owned temporary as well as the target.
        if self.0.path().parent() != Some(parent(path)?) {
            return Err(path_error(
                DeploymentStage::Prepare,
                path,
                &"the temporary and destination directories differ",
            ));
        }
        inspect_destination(path)
    }
    pub(super) fn persist(self, path: &Path) -> Result<Published, CertStoreError> {
        let file = self.0.persist(path).map_err(|error| {
            path_error(
                DeploymentStage::Replace,
                path,
                &format_args!("replace destination: {}", error.error),
            )
        })?;
        crate::state_file::sync_directory(parent(path)?).map_err(|error| {
            path_error(
                DeploymentStage::Replace,
                path,
                &format_args!("sync parent directory: {error}"),
            )
        })?;
        Ok(Published(file))
    }
}

#[cfg(test)]
mod tests;
