//! Prepare the complete artifact set, then replace regular files at stable paths.
//!
//! Preparation never changes a live destination. Commit replaces files individually,
//! so a commit failure can leave a partial set; callers must not reload on failure.
//! No links or directory swaps are used. Dropping a prepared set removes its temporary
//! files on ordinary failure/cancellation; process crashes can leave temporary files.
use crate::issuance::IssueError;
use crate::issuance::deployment::{
    DeploymentArtifacts, DeploymentPermissions, DeploymentTarget, permissions,
};
use aster_acme::storage::issuance::CertStoreError;
use aster_acme::storage::issuance::DeploymentStage;
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};
#[cfg(unix)]
mod anchored;
#[cfg(any(not(unix), test))]
mod portable;
#[cfg(unix)]
use crate::issuance::deployment::publication::anchored::{Published, Temporary};
#[cfg(not(unix))]
use crate::issuance::deployment::publication::portable::{Published, Temporary};

/// Owns all fully written/synced files until the explicit commit boundary.
pub(super) struct PreparedPublication {
    files: Vec<PreparedFile>,
}

struct PreparedFile {
    destination: PathBuf,
    temporary: Temporary,
    expected: ExpectedFile,
}

struct ExpectedFile {
    digest: [u8; 32],
    length: u64,
    #[cfg(unix)]
    mode: Option<u32>,
}

struct PublishedFile {
    destination: PathBuf,
    published: Published,
    expected: ExpectedFile,
}

struct Destination<'a> {
    path: PathBuf,
    contents: &'a [u8],
    mode: Option<u32>,
}

impl PreparedPublication {
    pub(super) fn prepare(
        deployment: &str,
        target: &DeploymentTarget,
        artifacts: &DeploymentArtifacts,
        permissions: &DeploymentPermissions,
    ) -> Result<Self, IssueError> {
        permissions::validate(deployment, permissions)?;
        let files = match target {
            DeploymentTarget::Directory { path } => {
                crate::state_file::ensure_directory(path).map_err(|error| {
                    path_error(
                        DeploymentStage::Prepare,
                        path,
                        &format_args!("inspect target directory: {error}"),
                    )
                })?;
                [
                    (
                        "fullchain.pem",
                        artifacts.fullchain.as_slice(),
                        permissions.file_mode,
                    ),
                    (
                        "cert.pem",
                        artifacts.certificate.as_slice(),
                        permissions.file_mode,
                    ),
                    (
                        "ca.pem",
                        artifacts.ca_chain.as_slice(),
                        permissions.file_mode,
                    ),
                    (
                        "private-key.pem",
                        artifacts.private_key.as_slice(),
                        permissions.key_mode,
                    ),
                ]
                .into_iter()
                .map(|(name, contents, mode)| Destination {
                    path: path.join(name),
                    contents,
                    mode,
                })
                .collect()
            }
            DeploymentTarget::Files {
                certificate,
                fullchain,
                ca_chain,
                private_key,
                pkcs12,
                ..
            } => {
                let pkcs12_destination: Option<(&Option<PathBuf>, &[u8], Option<u32>)> = match (
                    pkcs12,
                    &artifacts.pkcs12,
                ) {
                    (Some(_), Some(bundle)) => {
                        Some((pkcs12, bundle.as_slice(), permissions.key_mode))
                    }
                    (Some(path), None) => {
                        return Err(IssueError::from(path_error(
                            DeploymentStage::Prepare,
                            path,
                            &"the PKCS#12 bundle was not prepared; a resolvable password source is required",
                        )));
                    }
                    (None, _) => None,
                };
                [
                    (
                        private_key,
                        artifacts.private_key.as_slice(),
                        permissions.key_mode,
                    ),
                    (
                        certificate,
                        artifacts.certificate.as_slice(),
                        permissions.file_mode,
                    ),
                    (
                        fullchain,
                        artifacts.fullchain.as_slice(),
                        permissions.file_mode,
                    ),
                    (
                        ca_chain,
                        artifacts.ca_chain.as_slice(),
                        permissions.file_mode,
                    ),
                ]
                .into_iter()
                .chain(pkcs12_destination)
                .filter_map(|(path, contents, mode)| {
                    path.as_ref().map(|path| Destination {
                        path: path.clone(),
                        contents,
                        mode,
                    })
                })
                .collect()
            }
        };
        Ok(stage_all(deployment, files, stage_file)?)
    }

    pub(super) fn commit(self) -> Result<(), IssueError> {
        self.commit_observed(|| {})
    }

    fn commit_observed(self, after_replacement: impl Fn()) -> Result<(), IssueError> {
        // Recheck the whole set after preparation before replacing the first file.
        // Unix IO stays anchored even if a path changes after the last check.
        // Initial resolution and the portable path adapter need trusted ancestors.
        for file in &self.files {
            file.temporary.inspect(&file.destination)?;
        }
        let mut published = Vec::with_capacity(self.files.len());
        for file in self.files {
            let result = file
                .temporary
                .inspect(&file.destination)
                .and_then(|()| file.temporary.persist(&file.destination));
            match result {
                Ok(handle) => published.push(PublishedFile {
                    destination: file.destination,
                    published: handle,
                    expected: file.expected,
                }),
                Err(error) => return Err(partial_error(&published, error)),
            }
            after_replacement();
        }
        for file in &published {
            file.published
                .verify(&file.destination, &file.expected)
                .map_err(|error| partial_error(&published, error))?;
        }
        Ok(())
    }
}

fn partial_error(published: &[PublishedFile], error: CertStoreError) -> IssueError {
    CertStoreError::PartialDeployment {
        completed: published
            .iter()
            .map(|file| file.destination.clone())
            .collect(),
        cause: Box::new(error),
    }
    .into()
}

fn verify_contents(file: File, expected: &ExpectedFile, path: &Path) -> Result<(), CertStoreError> {
    let metadata = file.metadata().map_err(|error| {
        path_error(
            DeploymentStage::Verify,
            path,
            &format_args!("verify metadata: {error}"),
        )
    })?;
    if !metadata.is_file() || metadata.len() != expected.length {
        return Err(path_error(
            DeploymentStage::Verify,
            path,
            &"file type or length changed",
        ));
    }
    #[cfg(unix)]
    if let Some(mode) = expected.mode {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o7777 != mode {
            return Err(path_error(
                DeploymentStage::Verify,
                path,
                &"permissions changed",
            ));
        }
    }
    let mut digest = Sha256::new();
    let mut reader = file.take(expected.length.saturating_add(1));
    let mut buffer = zeroize::Zeroizing::new([0_u8; 8192]);
    let mut length = 0_u64;
    loop {
        let read = reader.read(buffer.as_mut()).map_err(|error| {
            path_error(
                DeploymentStage::Verify,
                path,
                &format_args!("verify contents: {error}"),
            )
        })?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        length += read as u64;
    }
    if length != expected.length || <[u8; 32]>::from(digest.finalize()) != expected.digest {
        return Err(path_error(
            DeploymentStage::Verify,
            path,
            &"contents changed",
        ));
    }
    Ok(())
}

/// The collection owns each successfully prepared file before starting the next.
/// Any preparation error therefore drops every temporary file without committing.
fn stage_all(
    deployment: &str,
    files: Vec<Destination<'_>>,
    mut stage: impl FnMut(&Destination<'_>) -> Result<Temporary, CertStoreError>,
) -> Result<PreparedPublication, CertStoreError> {
    if files.is_empty() {
        return Err(CertStoreError::InvalidDeployment {
            deployment: deployment.to_owned(),
            detail: "exact deployment needs at least one file destination".into(),
        });
    }
    let mut seen = std::collections::HashSet::new();
    for file in &files {
        if !seen.insert(&file.path) {
            return Err(path_error(
                DeploymentStage::Prepare,
                &file.path,
                &"is listed more than once",
            ));
        }
        inspect_destination(DeploymentStage::Prepare, &file.path)?;
    }
    let mut prepared = Vec::with_capacity(files.len());
    for file in files {
        let temporary = stage(&file)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt as _;
            Some(
                temporary
                    .as_file()
                    .metadata()
                    .map_err(|error| {
                        path_error(
                            DeploymentStage::Prepare,
                            &file.path,
                            &format_args!("inspect staged permissions: {error}"),
                        )
                    })?
                    .permissions()
                    .mode()
                    & 0o7777,
            )
        };
        prepared.push(PreparedFile {
            destination: file.path,
            temporary,
            expected: ExpectedFile {
                digest: Sha256::digest(file.contents).into(),
                length: file.contents.len() as u64,
                #[cfg(unix)]
                mode,
            },
        });
    }
    Ok(PreparedPublication { files: prepared })
}

fn stage_file(file: &Destination<'_>) -> Result<Temporary, CertStoreError> {
    let mut temporary = Temporary::create(&file.path).map_err(|error| {
        path_error(
            DeploymentStage::Prepare,
            &file.path,
            &format_args!("stage file: {error}"),
        )
    })?;
    temporary
        .as_file_mut()
        .write_all(file.contents)
        .map_err(|error| {
            path_error(
                DeploymentStage::Prepare,
                &file.path,
                &format_args!("write file: {error}"),
            )
        })?;
    #[cfg(unix)]
    if let Some(mode) = file.mode {
        use std::os::unix::fs::PermissionsExt as _;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| {
                path_error(
                    DeploymentStage::Prepare,
                    &file.path,
                    &format_args!("set permissions: {error}"),
                )
            })?;
    }
    #[cfg(not(unix))]
    if file.mode.is_some() {
        return Err(path_error(
            DeploymentStage::Prepare,
            &file.path,
            &"Unix file modes are unsupported on this platform",
        ));
    }
    temporary.as_file().sync_all().map_err(|error| {
        path_error(
            DeploymentStage::Prepare,
            &file.path,
            &format_args!("sync file: {error}"),
        )
    })?;
    Ok(temporary)
}

/// Check a destination before replacing it (`Prepare`) or after (`Verify`).
fn inspect_destination(stage: DeploymentStage, path: &Path) -> Result<(), CertStoreError> {
    if !path.is_absolute() {
        return Err(path_error(stage, path, &"is not an absolute path"));
    }
    let parent = parent(path)?;
    crate::state_file::ensure_directory(parent).map_err(|error| {
        path_error(
            stage,
            parent,
            &format_args!("inspect parent directory: {error}"),
        )
    })?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            Err(path_error(stage, path, &"not a regular file"))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(path_error(
            stage,
            path,
            &format_args!("inspect destination: {error}"),
        )),
    }
}

fn parent(path: &Path) -> Result<&Path, CertStoreError> {
    path.parent()
        .ok_or_else(|| path_error(DeploymentStage::Prepare, path, &"has no parent directory"))
}

fn path_error(
    stage: DeploymentStage,
    path: &Path,
    detail: &dyn std::fmt::Display,
) -> CertStoreError {
    CertStoreError::Destination {
        path: path.to_path_buf(),
        stage,
        detail: detail.to_string(),
    }
}

#[cfg(test)]
mod tests;
