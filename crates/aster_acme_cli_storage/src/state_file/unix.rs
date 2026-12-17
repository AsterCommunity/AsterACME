//! Unix policy preserves anchored Forge IO and existing private-file invariants.
//!
//! TODO(AsterFs #3): centralize owner/mode and descriptor-relative no-follow IO in
//! the filesystem foundation once published, replacing this Forge-backed adapter.
//! <https://github.com/AsterCommunity/AsterFs/issues/3>
pub(super) use aster_forge_utils::state_directory::StateDirectory as Directory;
use std::{
    fs::{self, File, Metadata},
    io,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::Path,
};

pub(super) const VIEW_KIND: crate::state_file::ViewKind = crate::state_file::ViewKind::Link;

pub(super) fn linked(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}
pub(super) fn check_private(metadata: &Metadata) -> io::Result<()> {
    if metadata.nlink() != 1
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "managed file must be owner-private and single-linked",
        ));
    }
    Ok(())
}
/// The rule `Directory::open` applies: owned by this user, not writable by others.
pub(super) fn owner_controlled(directory: &Metadata) -> bool {
    directory.uid() == rustix::process::geteuid().as_raw()
        && directory.permissions().mode() & 0o022 == 0
}
pub(super) fn prepare_directory(path: &Path) -> io::Result<()> {
    if !owner_controlled(&fs::symlink_metadata(path)?) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "storage directory must be owner-controlled",
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
pub(super) fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
pub(super) fn create_view_link(target: &Path, path: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, path)
}

pub(super) fn identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

pub(super) fn entry_identity(path: &Path) -> io::Result<(u64, u64)> {
    // lstat observes the final entry without following it or opening its contents.
    let metadata = fs::symlink_metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

pub(super) fn open_external_private(path: &Path) -> io::Result<File> {
    let file = open_regular(path)?;
    check_private(&file.metadata()?)?;
    Ok(file)
}

pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    let file = File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("published file is not regular"));
    }
    Ok(file)
}

pub(super) fn expose_public_file(file: &File) -> io::Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o644))
}
pub(super) fn expose_public_directory(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}
