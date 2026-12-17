//! Ordinary Unix permission modes; no implicit Windows ACL translation.
use crate::issuance::{IssueError, deployment::DeploymentPermissions};

pub(super) fn validate(
    deployment: &str,
    permissions: &DeploymentPermissions,
) -> Result<(), IssueError> {
    if permissions
        .file_mode
        .into_iter()
        .chain(permissions.key_mode)
        .any(|mode| mode > 0o777)
    {
        return Err(super::invalid(
            deployment,
            "file mode must contain only ordinary octal permission bits (000-777)",
        ));
    }
    #[cfg(not(unix))]
    if permissions.file_mode.is_some() || permissions.key_mode.is_some() {
        return Err(super::invalid(
            deployment,
            "Unix file modes are unsupported on this platform; inherited platform permissions apply",
        ));
    }
    Ok(())
}
