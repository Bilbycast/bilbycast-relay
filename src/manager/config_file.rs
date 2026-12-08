// Copyright (c) 2026 Softside Tech Pty Ltd. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rewriting the relay's config file so that a write which fails leaves the
//! file as it was (relay#20).
//!
//! The relay rewrites its config file to keep what the manager gives it — the
//! credentials at registration and rotation, and every `configure_distribution`
//! push — and the next start refuses a file that does not parse. It used to
//! truncate the file and then write it (`std::fs::write`), so a write that
//! failed part-way (a full disk, a quota, the file-size limit, an I/O error)
//! left a fragment, and the relay would not start again until someone repaired
//! the file by hand.
//!
//! Where the file's directory takes new files, the new contents go to a
//! temporary file beside it, flushed to disk and renamed over it, so the file
//! is the old one or the new one whatever happens. A packaged install cannot do
//! that: `/etc/bilbycast` belongs to root, and only `relay.json` in it to the
//! relay's user. There the file is rewritten in place, but only once the room
//! the new contents need has been set aside, so running out of space, quota or
//! the file-size limit fails before a byte of the file changes. So is a file
//! the kernel will not rename a new one over although its directory takes the
//! temporary file: `relay.json` bind-mounted on its own into a container
//! (`EBUSY`), or owned by another user in a sticky directory (`EPERM`) — both
//! layouts a plain write served. What the overwrite cannot cover is an I/O
//! error or the machine stopping while the bytes themselves are being
//! overwritten, nor, on a copy-on-write filesystem (btrfs, ZFS), running out of
//! space for the overwrite itself, which needs fresh blocks that the
//! reservation does not set aside.

use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Replace the contents of the file at `path` with `body`, on disk before it
/// returns.
///
/// An existing file must be one this process may write, as it had to be when
/// this was a plain write: a directory that would take a new file does not
/// override a file that is read-only to the relay. It keeps its mode; renamed
/// over, it then belongs to the relay's user and group. A missing file is
/// created, readable and writable by its owner only, which needs a directory
/// that takes new files. A symlink is followed, and the file it names
/// replaced.
pub(super) fn write(path: &Path, body: &[u8]) -> io::Result<()> {
    write_renaming_with(path, body, |tmp, path| std::fs::rename(tmp, path))
}

/// [`write`], with `rename` putting the temporary file in the file's place.
fn write_renaming_with(
    path: &Path,
    body: &[u8],
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let existing = match OpenOptions::new().write(true).open(&path) {
        Ok(file) => Some(file),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let mode = existing.as_ref().map(|file| file.metadata().map(|m| m.permissions())).transpose()?;
    let tmp = temp_path(&path)?;
    match (create_temp(&tmp), existing) {
        (Ok(tmp_file), existing) => {
            replace_with(tmp_file, &tmp, &path, body, mode, existing.as_ref(), rename)
        }
        // The directory takes no new file — the packaged layout — so this is
        // the only way to keep the file current.
        (Err(_), Some(file)) => write_in_place(&file, body, reserve),
        (Err(e), None) => Err(e),
    }
}

/// `.relay.json.tmp` beside `relay.json`: hidden, and not the
/// `relay.json.tmp` `install-relay.sh` writes its own copy through.
fn temp_path(path: &Path) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("{} names no file", path.display()))
    })?;
    let mut tmp = std::ffi::OsString::from(".");
    tmp.push(name);
    tmp.push(".tmp");
    Ok(path.with_file_name(tmp))
}

/// The temporary file, new and the owner's alone until it takes the old
/// file's mode. One a stopped relay left behind is removed rather than reused,
/// so nothing of its own — its permissions, a link in its place — carries
/// into the new file.
fn create_temp(tmp: &Path) -> io::Result<File> {
    let _ = std::fs::remove_file(tmp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(tmp)
}

/// Write `body` to `tmp_file`, flush it and `rename` it over `path`. A
/// failure before the rename removes the temporary file and leaves `path` as
/// it was. A rename the kernel refuses — `path` is a mount point of its own
/// (`EBUSY`), or another user's file in a sticky directory (`EPERM`) — then
/// rewrites `existing`, open for write, in place, as where the directory takes
/// no new file; with no file there to fall back on, the refused rename fails
/// the save.
fn replace_with(
    mut tmp_file: File,
    tmp: &Path,
    path: &Path,
    body: &[u8],
    mode: Option<Permissions>,
    existing: Option<&File>,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let written = tmp_file
        .write_all(body)
        .and_then(|()| mode.map_or(Ok(()), |mode| tmp_file.set_permissions(mode)))
        .and_then(|()| tmp_file.sync_all());
    drop(tmp_file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    if let Err(refused) = rename(tmp, path) {
        // Gone first, so the room it holds is free for the reservation.
        let _ = std::fs::remove_file(tmp);
        let Some(file) = existing else { return Err(refused) };
        return write_in_place(file, body, reserve).map_err(|e| {
            let why = format!(
                "renaming over it was refused ({refused}), and rewriting it in place failed: {e}"
            );
            io::Error::new(e.kind(), why)
        });
    }
    // The rename is on disk only once the directory is. It has happened
    // either way, so a directory that cannot be flushed is not a failure.
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        let _ = File::open(dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

/// Overwrite `file` with `body` where it is: set aside room for all of it with
/// `reserve` first, then write it from the start, cut the file to its length
/// and flush it. A reservation that fails leaves every byte of the file as it
/// was.
fn write_in_place(
    file: &File,
    body: &[u8],
    reserve: impl FnOnce(&File, u64) -> io::Result<()>,
) -> io::Result<()> {
    let old_len = file.metadata()?.len();
    let len = body.len() as u64;
    if let Err(e) = reserve(file, len) {
        // A reservation can lengthen the file, with zeros, before it fails;
        // cutting it back to its old length keeps every byte it held.
        return match file.set_len(old_len) {
            Ok(()) => Err(e),
            Err(cut) => Err(io::Error::new(
                e.kind(),
                format!("{e}, and the file could not be cut back to its old length: {cut}"),
            )),
        };
    }
    let mut writer = file;
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(body)?;
    file.set_len(len)?;
    file.sync_all()
}

/// Set aside room for `len` bytes of `file`, so that writing them cannot run
/// out of space, quota or the file-size limit part-way. It may lengthen the
/// file to `len`, with zeros.
fn reserve(file: &File, len: u64) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if len > 0 {
        use std::os::fd::AsRawFd;
        let off = libc::off_t::try_from(len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "the file would be too long")
        })?;
        loop {
            // SAFETY: a plain system call on a descriptor `file` keeps open
            // for the length of it; it reads no memory of ours.
            if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, off) } == 0 {
                return Ok(());
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EINTR) => continue,
                // A filesystem that cannot set room aside so: write it out.
                Some(libc::EOPNOTSUPP | libc::ENOSYS) => break,
                _ => return Err(e),
            }
        }
    }
    zero_fill(file, len)
}

/// Lengthen `file` to `len` with zeros, if it is shorter, and flush them, so
/// that a filesystem which finds out it is full only at the flush says so
/// now.
fn zero_fill(file: &File, len: u64) -> io::Result<()> {
    let old_len = file.metadata()?.len();
    if len <= old_len {
        return Ok(());
    }
    let mut writer = file;
    writer.seek(SeekFrom::Start(old_len))?;
    io::copy(&mut io::repeat(0).take(len - old_len), &mut writer)?;
    file.sync_data()
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const OLD: &[u8] = br#"{ "quic_addr": "0.0.0.0:4433" }"#;

    fn new_body(len: usize) -> Vec<u8> {
        let mut body = br#"{ "api_addr": ""#.to_vec();
        body.resize(len - 3, b'x');
        body.extend_from_slice(br#"" }"#);
        body
    }

    /// Renamed over, with the old file's mode.
    #[test]
    fn a_file_in_a_directory_that_takes_new_files_is_replaced_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        std::fs::write(&path, OLD).unwrap();
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
            std::fs::metadata(&path).unwrap().ino()
        };
        let body = new_body(4096);

        write(&path, &body).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), body);
        assert!(!dir.path().join(".relay.json.tmp").exists(), "the temporary file was left");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = std::fs::metadata(&path).unwrap();
            assert_ne!(meta.ino(), inode, "the file was rewritten in place, not replaced");
            assert_eq!(meta.mode() & 0o777, 0o640);
        }
    }

    /// The packaged layout: the directory is root's, the file the relay's. The
    /// file is overwritten where it is, longer and shorter alike, and stays
    /// the same file with the same mode.
    #[cfg(unix)]
    #[test]
    fn a_file_whose_directory_takes_no_new_files_is_rewritten_in_place() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        std::fs::write(&path, OLD).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        let inode = std::fs::metadata(&path).unwrap().ino();
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o555)).unwrap();
        let _restore = Restore(dir.path().to_path_buf());
        if File::create(dir.path().join("probe")).is_ok() {
            eprintln!("skipped: this process creates files in a read-only directory (root)");
            return;
        }

        for body in [new_body(4096), OLD.to_vec()] {
            write(&path, &body).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), body);
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.ino(), inode, "the file was replaced, not rewritten");
            assert_eq!(meta.mode() & 0o777, 0o640);
        }
    }

    /// The kernel refuses the rename although the directory took the
    /// temporary file: `relay.json` bind-mounted on its own into a container
    /// (`EBUSY`), or another user's file in a sticky directory (`EPERM`). A
    /// plain write served both, so the file is rewritten in place instead, and
    /// stays the same file with the same mode.
    #[cfg(unix)]
    #[test]
    fn a_rename_the_kernel_refuses_rewrites_the_file_in_place() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        for errno in [libc::EBUSY, libc::EPERM] {
            let dir = tempfile::tempdir().unwrap();
            // As `write` names them, a temporary directory's links resolved.
            let root = std::fs::canonicalize(dir.path()).unwrap();
            let path = root.join("relay.json");
            let tmp = root.join(".relay.json.tmp");
            std::fs::write(&path, OLD).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
            let inode = std::fs::metadata(&path).unwrap().ino();
            let body = new_body(4096);
            let mut asked = false;

            write_renaming_with(&path, &body, |from, to| {
                asked = true;
                assert_eq!((from, to), (tmp.as_path(), path.as_path()));
                assert_eq!(std::fs::read(from).unwrap(), body, "the temporary file is not whole");
                Err(io::Error::from_raw_os_error(errno))
            })
            .unwrap_or_else(|e| panic!("errno {errno}: the save failed: {e}"));

            assert!(asked, "errno {errno}: the temporary file was never offered to rename");
            assert_eq!(std::fs::read(&path).unwrap(), body, "errno {errno}");
            let meta = std::fs::metadata(&path).unwrap();
            assert_eq!(meta.ino(), inode, "errno {errno}: the file was replaced, not rewritten");
            assert_eq!(meta.mode() & 0o777, 0o640, "errno {errno}");
            assert!(!tmp.exists(), "errno {errno}: the temporary file was left");
        }
    }

    /// With no file to rewrite in place, a refused rename fails the save, and
    /// leaves nothing behind.
    #[cfg(unix)]
    #[test]
    fn a_refused_rename_with_no_file_to_fall_back_on_fails_the_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");

        let err = write_renaming_with(&path, OLD, |_, _| {
            Err(io::Error::from_raw_os_error(libc::EBUSY))
        })
        .unwrap_err();

        assert_eq!(err.raw_os_error(), Some(libc::EBUSY));
        assert!(!path.exists(), "the save made a file");
        assert!(!dir.path().join(".relay.json.tmp").exists(), "the temporary file was left");
    }

    /// A reservation that fails, having lengthened the file first as a
    /// partial `fallocate` can, leaves every byte of the file as it was.
    #[test]
    fn a_reservation_that_fails_leaves_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        std::fs::write(&path, OLD).unwrap();
        let file = OpenOptions::new().write(true).open(&path).unwrap();

        let err = write_in_place(&file, &new_body(4096), |file, len| {
            file.set_len(len / 2)?;
            Err(io::Error::new(io::ErrorKind::StorageFull, "no room"))
        })
        .unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        assert_eq!(std::fs::read(&path).unwrap(), OLD);
    }

    /// The rename replaces the file a symlink names, not the link.
    #[cfg(unix)]
    #[test]
    fn a_symlink_keeps_pointing_at_the_file_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.json");
        let link = dir.path().join("relay.json");
        std::fs::write(&target, OLD).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let body = new_body(100);

        write(&link, &body).unwrap();

        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), body);
    }

    /// A new file holds credentials, so only its owner reads it.
    #[cfg(unix)]
    #[test]
    fn a_missing_file_is_created_for_its_owner_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");

        write(&path, OLD).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), OLD);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    /// A file the relay may not write stays as it is, though the directory
    /// would take the temporary file that could replace it.
    #[cfg(unix)]
    #[test]
    fn a_file_the_relay_may_not_write_is_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.json");
        std::fs::write(&path, OLD).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o440)).unwrap();
        if OpenOptions::new().write(true).open(&path).is_ok() {
            eprintln!("skipped: this process writes a read-only file (root)");
            return;
        }

        let err = write(&path, &new_body(100)).unwrap_err();

        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read(&path).unwrap(), OLD);
    }

    /// Gives a test directory its write permission back, so it can be removed.
    #[cfg(unix)]
    pub(in crate::manager) struct Restore(pub(in crate::manager) PathBuf);

    #[cfg(unix)]
    impl Drop for Restore {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, Permissions::from_mode(0o755));
        }
    }
}
