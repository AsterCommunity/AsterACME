//! Persisted destination ownership: configuration checks are serialized across certificates.
use crate::issuance::deployment::{DeploymentBinding, DeploymentTarget};
use crate::issuance::io_error;
use crate::issuance::shown;
use crate::issuance::{
    CertificateName, CliIssueStore, IssueError, managed_file_present, selection,
};
use crate::toml_file::{self, FileLease, LockMode};
use aster_acme::issuance::LeaseKind;
use aster_acme::storage::issuance::DeploymentStage;
use aster_acme::storage::issuance::{CertStoreError, StoreFile, StoreLimit};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};

impl CliIssueStore {
    pub(in crate::issuance::deployment) async fn deployment_config_lease(
        &self,
    ) -> Result<Arc<FileLease>, IssueError> {
        let path = self.root.join(".locks/deployment-config.lock");
        let task_path = path.clone();
        let lease =
            tokio::task::spawn_blocking(move || toml_file::lock(&path, LockMode::Exclusive))
                .await
                .map_err(|_| crate::issuance::worker(&self.root, &task_path))?
                .map_err(|error| {
                    toml_file::lease_error(
                        error,
                        &self.root,
                        &task_path,
                        LeaseKind::DeploymentConfiguration,
                    )
                })?;
        Ok(Arc::new(lease))
    }
}

pub(super) fn paths(target: &DeploymentTarget) -> Vec<PathBuf> {
    match target {
        DeploymentTarget::Directory { path } => {
            ["cert.pem", "private-key.pem", "ca.pem", "fullchain.pem"]
                .map(|file| path.join(file))
                .into()
        }
        DeploymentTarget::Files {
            certificate,
            private_key,
            ca_chain,
            fullchain,
            pkcs12,
            ..
        } => certificate
            .iter()
            .chain(private_key.iter())
            .chain(ca_chain.iter())
            .chain(fullchain.iter())
            .chain(pkcs12.iter())
            .cloned()
            .collect(),
    }
}

fn normalized(path: &Path) -> Result<PathBuf, IssueError> {
    // Resolve ancestor symlinks and '..' even when a destination does not exist yet.
    let filename = path
        .file_name()
        .ok_or_else(|| prepare_error(path, "names no file".into()))?;
    let parent = path
        .parent()
        .ok_or_else(|| prepare_error(path, "has no parent directory".into()))?;
    let parent = fs::canonicalize(parent)
        .map_err(|error| prepare_error(parent, format!("cannot resolve the directory: {error}")))?;
    Ok(parent.join(filename))
}

fn prepare_error(path: &Path, detail: String) -> IssueError {
    CertStoreError::Destination {
        path: path.to_path_buf(),
        stage: DeploymentStage::Prepare,
        detail,
    }
    .into()
}

fn password_path(path: &Path) -> Result<PathBuf, IssueError> {
    let mut ancestor = path;
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(ancestor) {
            Ok(mut resolved) => {
                for component in missing.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                // A missing ordinary component can be compared via its nearest existing
                // ancestor. A dangling link cannot establish ownership and stays an error.
                match fs::symlink_metadata(ancestor) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    _ => {
                        return Err(prepare_error(
                            ancestor,
                            "cannot resolve the PKCS#12 password file location".into(),
                        ));
                    }
                }
                missing.push(
                    ancestor
                        .file_name()
                        .ok_or_else(|| {
                            prepare_error(path, "invalid PKCS#12 password file path".into())
                        })?
                        .to_owned(),
                );
                ancestor = ancestor.parent().ok_or_else(|| {
                    prepare_error(path, "invalid PKCS#12 password file parent".into())
                })?;
            }
            Err(_) => {
                return Err(prepare_error(
                    ancestor,
                    "cannot resolve the PKCS#12 password file location".into(),
                ));
            }
        }
    }
}

fn overlaps(left: &Path, right: &Path) -> Result<bool, IssueError> {
    if left == right {
        return Ok(true);
    }
    let identify = |path: &Path| match crate::state_file::entry_identity(path) {
        Ok(identity) => Ok(Some(identity)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(prepare_error(
            path,
            "cannot inspect deployment or password file identity".into(),
        )),
    };
    match (identify(left)?, identify(right)?) {
        (Some(left), Some(right)) => Ok(left == right),
        _ => Ok(false),
    }
}

fn overlaps_any(path: &Path, others: &HashSet<PathBuf>) -> Result<bool, IssueError> {
    for other in others {
        if overlaps(path, other)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a resolved destination lies inside the data directory's own state.
fn managed_state(root: &Path, path: &Path) -> bool {
    ["accounts", "certs", ".locks"]
        .iter()
        .any(|directory| path.starts_with(root.join(directory)))
        || ["config.toml", "config.toml.lock", "crash.log"]
            .iter()
            .any(|file| path == root.join(file))
}

/// The binding's resolved destinations, refusing duplicates and managed state.
fn wanted_paths(root: &Path, binding: &DeploymentBinding) -> Result<HashSet<PathBuf>, IssueError> {
    let invalid = |detail: String| super::invalid(&binding.id, detail);
    let root_path = fs::canonicalize(root).map_err(|_| {
        io_error(
            root,
            root,
            StoreFile::Catalog,
            "cannot resolve the data directory",
        )
    })?;
    let mut wanted = HashSet::new();
    for path in paths(&binding.target) {
        let path = normalized(&path)?;
        if managed_state(&root_path, &path) {
            return Err(invalid(format!(
                "destination {} overlaps managed account/certificate state",
                path.display()
            )));
        }
        if !wanted.insert(path.clone()) {
            return Err(invalid(format!("duplicate destination {}", path.display())));
        }
    }
    Ok(wanted)
}

pub(super) fn check_conflicts(
    root: &Path,
    owner: &CertificateName,
    binding: &DeploymentBinding,
) -> Result<(), IssueError> {
    let invalid = |detail: String| super::invalid(&binding.id, detail);
    let wanted = wanted_paths(root, binding)?;
    let password_file = match &binding.target {
        DeploymentTarget::Files {
            pkcs12_password_file: Some(path),
            ..
        } => Some(password_path(path)?),
        _ => None,
    };
    if let Some(path) = &password_file
        && overlaps_any(path, &wanted)?
    {
        return Err(invalid(format!(
            "a destination overlaps its PKCS#12 password file {}",
            path.display()
        )));
    }
    let catalog = root.join("certs");
    for (index, item) in fs::read_dir(&catalog)
        .map_err(|_| {
            io_error(
                root,
                &catalog,
                StoreFile::Catalog,
                "cannot enumerate entries",
            )
        })?
        .enumerate()
    {
        if index >= 1024 {
            return Err(IssueError::from(CertStoreError::Limit {
                limit: StoreLimit::Scan,
                path: shown(root, &catalog),
            }));
        }
        let item =
            item.map_err(|_| io_error(root, &catalog, StoreFile::Catalog, "cannot read an entry"))?;
        if !item
            .file_type()
            .map_err(|_| {
                io_error(
                    root,
                    &catalog,
                    StoreFile::Catalog,
                    "cannot inspect an entry",
                )
            })?
            .is_dir()
            || !managed_file_present(root, &item.path().join("cert.toml"))?
        {
            continue;
        }
        let config = selection(&item.path())?;
        for existing in config.cert.deployments {
            if config.cert.name == *owner && existing.id == binding.id {
                continue;
            }
            if let DeploymentTarget::Files {
                pkcs12_password_file: Some(path),
                ..
            } = &existing.target
                && overlaps_any(&password_path(path)?, &wanted)?
            {
                return Err(invalid(format!(
                    "a destination overlaps the PKCS#12 password file of certificate '{}' deployment '{}'",
                    config.cert.name, existing.id
                )));
            }
            for path in paths(&existing.target) {
                let path = normalized(&path)?;
                if let Some(password) = &password_file
                    && overlaps(password, &path)?
                {
                    return Err(invalid(format!(
                        "its PKCS#12 password file overlaps certificate '{}' deployment '{}'",
                        config.cert.name, existing.id
                    )));
                }
                if wanted.contains(&path) {
                    return Err(invalid(format!(
                        "destination {} conflicts with certificate '{}' deployment '{}'",
                        path.display(),
                        config.cert.name,
                        existing.id
                    )));
                }
            }
        }
    }
    Ok(())
}
