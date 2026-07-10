use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

use anyhow::{Context, Result};

const LOCK_FILENAME: &str = "ddrs.lock";

/// Exclusive OS lock preventing concurrent clients from sharing a cache directory.
#[derive(Debug)]
pub(crate) struct InstanceLock {
    _file: File,
}

impl InstanceLock {
    pub(crate) fn acquire(cache_path: &Path) -> Result<Self> {
        std::fs::create_dir_all(cache_path).with_context(|| {
            format!("failed to create cache directory: {}", cache_path.display())
        })?;

        let lock_path = cache_path.join(LOCK_FILENAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("failed to open lock file: {}", lock_path.display()))?;

        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => anyhow::bail!(
                "another DDRS instance is already running (lock file: {})",
                lock_path.display()
            ),
            Err(TryLockError::Error(error)) => {
                Err(error).with_context(|| format!("failed to lock file: {}", lock_path.display()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn lock_prevents_concurrent_clients_and_is_released_on_drop() -> Result<()> {
        let temp = tempdir()?;
        let cache_path = temp.path().join("nested").join("cache");
        let lock_path = cache_path.join(LOCK_FILENAME);

        let first_lock = InstanceLock::acquire(&cache_path)?;
        assert!(lock_path.is_file());

        let error = InstanceLock::acquire(&cache_path).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "another DDRS instance is already running (lock file: {})",
                lock_path.display()
            )
        );

        drop(first_lock);
        InstanceLock::acquire(&cache_path)?;

        Ok(())
    }
}
