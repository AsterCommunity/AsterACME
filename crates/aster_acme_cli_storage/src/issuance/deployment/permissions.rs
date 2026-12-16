//! Ordinary Unix permission modes; no implicit Windows ACL translation.
use crate::issuance::{IssueError, deployment::DeploymentPermissions};
use aster_acme::storage::issuance::CertStoreError;

pub(super) fn validate(permissions: &DeploymentPermissions) -> Result<(), IssueError> {
    if permissions
        .file_mode
        .into_iter()
        .chain(permissions.key_mode)
        .any(|mode| mode > 0o777)
    {
        return Err(IssueError::from(CertStoreError::InvalidDeployment(
            "file mode must contain only ordinary octal permission bits (000-777)".into(),
        )));
    }
    #[cfg(not(unix))]
    if permissions.file_mode.is_some() || permissions.key_mode.is_some() {
        return Err(IssueError::from(CertStoreError::InvalidDeployment("Unix file modes are unsupported on this platform; inherited platform permissions apply".into())));
    }
    Ok(())
}
