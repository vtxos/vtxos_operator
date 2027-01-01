//! One JSON file per side. A change is on disk before anything can depend on it.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::ops::Deref;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::Error;

/// A value and its file, locked against every other process until dropped.
pub struct Saved<T> {
    path: PathBuf,
    value: T,
    _lock: File,
}

impl<T: Clone + Serialize + DeserializeOwned> Saved<T> {
    /// Starts a new file. Never replaces one, which may hold the only copy of a key.
    pub fn create(path: &Path, value: T) -> Result<Self, Error> {
        fs::create_dir_all(folder(path))?;
        let lock = lock(path)?;
        if path.exists() {
            return Err(Error::Storage(format!("{} already exists", path.display())));
        }
        write(path, &value)?;
        Ok(Self {
            path: path.into(),
            value,
            _lock: lock,
        })
    }

    /// Waits until no other process is using the file.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.exists() {
            return Err(Error::Storage(format!("{} does not exist", path.display())));
        }
        let lock = lock(path)?;
        Ok(Self {
            path: path.into(),
            value: serde_json::from_slice(&fs::read(path)?)?,
            _lock: lock,
        })
    }

    /// Writes the changed value, then adopts it. If writing fails, nothing has changed.
    pub fn update(&mut self, change: impl FnOnce(&mut T)) -> Result<(), Error> {
        let mut next = self.value.clone();
        change(&mut next);
        write(&self.path, &next)?;
        self.value = next;
        Ok(())
    }
}

impl<T> Deref for Saved<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

/// On a file of its own, because every update replaces the data file.
fn lock(path: &Path) -> Result<File, Error> {
    let lock = File::create(path.with_extension("lock"))?;
    lock.lock()?;
    Ok(lock)
}

/// A crash leaves either the old file or the new one, never a mix.
// ponytail: rewrites the whole file each time. Append to a log once histories run to thousands.
fn write<T: Serialize>(path: &Path, value: &T) -> Result<(), Error> {
    let temporary = path.with_extension("tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temporary)?;
    file.write_all(&serde_json::to_vec_pretty(value)?)?;
    file.sync_all()?;
    fs::rename(&temporary, path)?;
    File::open(folder(path))?.sync_all()?;
    Ok(())
}

fn folder(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if parent != Path::new("") => parent,
        _ => Path::new("."),
    }
}
