//! Reading a file out of a directory that a confined daemon writes.
//!
//! The applier, which is not confined, reads the staged settings from the management API's
//! directory and the leases from the network daemon's. Whoever writes such a directory
//! decides what is behind a name in it, so the file is opened once, without waiting for it
//! and without following a link, and only a regular file of a bounded size is read.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

/// Why nothing was read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ReadError {
    #[error("no such file")]
    Missing,
    #[error("not a regular file")]
    NotAFile,
    #[error("larger than {0} bytes")]
    TooLarge(u64),
    #[error(transparent)]
    Io(io::Error),
}

/// Open without ever waiting: the name could be a FIFO, and an applier that blocks on it
/// serves nobody. Nor is a symbolic link followed: what is read is a file in that directory.
#[cfg(target_os = "linux")]
fn open(path: &Path) -> Result<File, ReadError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    use rustix::fs::OFlags;
    use rustix::io::Errno;

    let flags = OFlags::NONBLOCK | OFlags::NOFOLLOW;
    let flags = i32::try_from(flags.bits()).map_err(|e| ReadError::Io(io::Error::other(e)))?;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(Errno::LOOP.raw_os_error()) {
                ReadError::NotAFile
            } else {
                open_error(e)
            }
        })
}

#[cfg(not(target_os = "linux"))]
fn open(path: &Path) -> Result<File, ReadError> {
    File::open(path).map_err(open_error)
}

fn open_error(e: io::Error) -> ReadError {
    if e.kind() == io::ErrorKind::NotFound {
        ReadError::Missing
    } else {
        ReadError::Io(e)
    }
}

/// Read the regular file at `path` into `into`, once, refusing more than `max` bytes. The
/// caller owns the buffer so that it can be one that is wiped.
pub(crate) fn read_bounded(path: &Path, max: u64, into: &mut Vec<u8>) -> Result<(), ReadError> {
    let file = open(path)?;
    let meta = file.metadata().map_err(ReadError::Io)?;
    if !meta.is_file() {
        return Err(ReadError::NotAFile);
    }
    if meta.len() > max {
        return Err(ReadError::TooLarge(max));
    }
    // The file may grow after the size check; the limit still holds.
    file.take(max.saturating_add(1))
        .read_to_end(into)
        .map_err(ReadError::Io)?;
    if u64::try_from(into.len()).unwrap_or(u64::MAX) > max {
        return Err(ReadError::TooLarge(max));
    }
    Ok(())
}
