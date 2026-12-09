use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use portable_atomic::AtomicU64;

use super::mmap_set::{MmapMode, MmapRuleSet};
use crate::cache_file::{BUCKET_RULE_SET, SharedCacheFile};

/// A file owned by the candidate until its configuration is accepted.
#[derive(Debug)]
struct PendingFile {
    path: PathBuf,
}

impl PendingFile {
    fn temporary_path(beside: &Path) -> io::Result<PathBuf> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let parent = beside
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        Ok(parent.join(format!(
            ".xrust-rule-set-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn write(beside: &Path, bytes: &[u8]) -> io::Result<Self> {
        let path = Self::temporary_path(beside)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        let pending = Self { path };
        file.write_all(bytes)?;
        Ok(pending)
    }

    fn retain(source: &Path) -> io::Result<Self> {
        let path = Self::temporary_path(source)?;
        fs::hard_link(source, &path)?;
        let pending = Self { path };
        if !fs::symlink_metadata(&pending.path)?.file_type().is_file() {
            return Err(io::Error::other("rule-set cache is not a regular file"));
        }
        Ok(pending)
    }

    fn persist(self, target: &Path) -> io::Result<()> {
        fs::rename(&self.path, target)
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug)]
enum FileUpdate {
    Write(PathBuf, PendingFile),
    Remove(PathBuf),
}

#[derive(Debug)]
enum CacheRecord {
    Bytes(Vec<u8>),
    File(PendingFile),
}

#[derive(Debug)]
enum StoreUpdate {
    Put(Vec<u8>, CacheRecord),
    Touch(Vec<u8>, [u8; 32], u64),
}

#[derive(Debug, Default)]
pub(super) struct CacheWrites {
    files: Vec<FileUpdate>,
    store: Vec<StoreUpdate>,
    deferred: bool,
}

impl CacheWrites {
    pub(super) fn preparing() -> Self {
        Self {
            deferred: true,
            ..Self::default()
        }
    }

    pub(super) fn append(&mut self, next: &mut Self) {
        self.files.append(&mut next.files);
        self.store.append(&mut next.store);
    }

    pub(super) fn is_deferred(&self) -> bool {
        self.deferred
    }

    pub(super) fn prepare_mmap(
        &mut self,
        path: &Path,
        bytes: &[u8],
        mode: MmapMode,
    ) -> io::Result<MmapRuleSet> {
        if file_matches(path, bytes) {
            if self.deferred {
                // Keep the accepted content across any rename by an old
                // updater, without duplicating matching pages on tmpfs.
                if let Ok(pending) = PendingFile::retain(path)
                    && let Ok(file) = File::open(&pending.path)
                    && let Ok(mapped) = MmapRuleSet::from_file(file, path, mode)
                    && mapped.raw_bytes() == bytes
                {
                    self.files.push(FileUpdate::Write(path.to_owned(), pending));
                    return Ok(mapped);
                }
            } else if let Ok(mapped) = MmapRuleSet::open_with_mode(path, mode)
                && mapped.raw_bytes() == bytes
            {
                return Ok(mapped);
            }
        }
        let pending = PendingFile::write(path, bytes)?;
        let mapped = MmapRuleSet::from_file(File::open(&pending.path)?, path, mode)?;
        self.files.push(FileUpdate::Write(path.to_owned(), pending));
        Ok(mapped)
    }

    pub(super) fn write(&mut self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        if self.deferred || !file_matches(path, bytes) {
            let pending = PendingFile::write(path, bytes)?;
            self.files.push(FileUpdate::Write(path.to_owned(), pending));
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, path: PathBuf) {
        self.files.push(FileUpdate::Remove(path));
    }

    pub(super) fn put(
        &mut self,
        cache: &SharedCacheFile,
        key: Vec<u8>,
        record: Vec<u8>,
    ) -> io::Result<()> {
        let record = if self.deferred {
            let beside = cache.lock().expect("cache file").options().path.clone();
            CacheRecord::File(PendingFile::write(Path::new(&beside), &record)?)
        } else {
            CacheRecord::Bytes(record)
        };
        self.store.push(StoreUpdate::Put(key, record));
        Ok(())
    }

    pub(super) fn touch(&mut self, key: Vec<u8>, hash: [u8; 32], stamp: u64) {
        self.store.push(StoreUpdate::Touch(key, hash, stamp));
    }

    pub(super) fn publish(self, cache: Option<&SharedCacheFile>) {
        for update in self.files {
            let (path, result) = match update {
                FileUpdate::Write(path, file) => {
                    let result = file.persist(&path);
                    (path, result)
                }
                FileUpdate::Remove(path) => {
                    let result = fs::remove_file(&path);
                    if result
                        .as_ref()
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                    {
                        continue;
                    }
                    (path, result)
                }
            };
            if let Err(error) = result {
                crate::logging::warn(format_args!(
                    "publish rule-set cache {}: {error}",
                    path.display()
                ));
            }
        }
        if let Some(cache) = cache {
            let mut changed = false;
            for update in self.store {
                match update {
                    StoreUpdate::Put(key, record) => {
                        let record = match record {
                            CacheRecord::Bytes(bytes) => Ok(bytes),
                            CacheRecord::File(file) => fs::read(&file.path),
                        };
                        match record {
                            Ok(record) => {
                                cache.lock().expect("cache file").put(
                                    BUCKET_RULE_SET,
                                    &key,
                                    record,
                                );
                                changed = true;
                            }
                            Err(error) => crate::logging::warn(format_args!(
                                "read staged rule-set cache: {error}"
                            )),
                        }
                    }
                    StoreUpdate::Touch(key, hash, stamp) => {
                        cache
                            .lock()
                            .expect("cache file")
                            .touch_rule_set(&key, hash, stamp);
                    }
                }
            }
            if changed && let Err(error) = cache.lock().expect("cache file").flush() {
                crate::logging::error(format_args!("save rule-set cache: {error}"));
            }
        }
    }
}

/// Compare with fixed scratch space instead of copying a large mmap cache.
pub(super) fn file_matches(path: &Path, bytes: &[u8]) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    if !file
        .metadata()
        .is_ok_and(|meta| meta.len() == bytes.len() as u64)
    {
        return false;
    }
    let mut scratch = [0u8; 8192];
    for chunk in bytes.chunks(scratch.len()) {
        if file.read_exact(&mut scratch[..chunk.len()]).is_err() || &scratch[..chunk.len()] != chunk
        {
            return false;
        }
    }
    true
}
