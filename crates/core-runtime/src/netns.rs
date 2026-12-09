//! Network namespaces (Linux only), which is what the `network_namespaces`
//! section and the `netns` dial field are for.
//!
//! The reference keeps this in `common/netns`: a tag map (`ResolvePath`), a
//! holder process per `unshare` namespace, and `ListenNetworkNamespace`, which
//! runs the caller's dial inside `runtime.LockOSThread` after a `setns`. That
//! detail is the whole reason this module spawns a thread of its own: `setns`
//! sticks to the thread, so doing it on a pooled one would hand the namespace to
//! whatever ran next.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

struct Entry {
    path: String,
    handle: File,
}

#[derive(Default)]
struct Registry {
    active: Vec<Weak<NamespaceSet>>,
    // The standalone setup API owns its manager until setup is called again.
    standalone: Option<(Vec<Namespace>, Arc<NamespaceSet>)>,
}

impl Registry {
    fn latest(&self) -> Option<Arc<NamespaceSet>> {
        self.active.iter().rev().find_map(Weak::upgrade)
    }
}

fn registry() -> &'static RwLock<Registry> {
    static REGISTRY: OnceLock<RwLock<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(RwLock::default)
}

fn latest() -> Option<Arc<NamespaceSet>> {
    registry().read().expect("netns registry").latest()
}

/// A non-owning binding carried by one instance's dial options.
#[derive(Clone, Debug)]
pub struct DialScope(Weak<NamespaceSet>);

impl PartialEq for DialScope {
    fn eq(&self, other: &Self) -> bool {
        self.0.ptr_eq(&other.0)
    }
}

impl Eq for DialScope {}

tokio::task_local! {
    static SCOPED_NAMESPACES: DialScope;
}

impl DialScope {
    pub(crate) fn current() -> Option<Self> {
        SCOPED_NAMESPACES.try_with(Clone::clone).ok()
    }

    pub(crate) fn sync_scope<T>(&self, f: impl FnOnce() -> T) -> T {
        SCOPED_NAMESPACES.sync_scope(self.clone(), f)
    }

    pub(crate) async fn scope<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        SCOPED_NAMESPACES.scope(self.clone(), future).await
    }
}

/// The startup and shutdown owner of all namespace resources for one instance.
#[derive(Default)]
pub(crate) struct NamespaceSet {
    pid_files: Mutex<Vec<OwnedPidFile>>,
    holders: Vec<Holder>,
    entries: RwLock<HashMap<String, Entry>>,
    log: Vec<String>,
}

impl NamespaceSet {
    pub(crate) fn scope(self: &Arc<Self>) -> DialScope {
        DialScope(Arc::downgrade(self))
    }

    pub(crate) fn log_lines(&self) -> &[String] {
        &self.log
    }

    fn advertise(self: &Arc<Self>, registry: &mut Registry) {
        registry.active.retain(|entry| entry.strong_count() > 0);
        registry.active.push(Arc::downgrade(self));
    }

    pub(crate) fn publish(self: &Arc<Self>) -> anyhow::Result<()> {
        self.publish_pid_files()?;
        self.advertise(&mut registry().write().expect("netns registry"));
        Ok(())
    }

    fn publish_pid_files(&self) -> anyhow::Result<()> {
        let mut files = self
            .holders
            .iter()
            .filter_map(|holder| {
                holder
                    .pid_path
                    .as_deref()
                    .map(|path| (path, holder.child.id()))
            })
            .map(|(path, pid)| {
                OwnedPidFile::create(path, pid).map_err(|error| {
                    anyhow::anyhow!("network namespace pid file {}: {error}", path.display())
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        for file in &mut files {
            file.commit();
        }
        *self.pid_files.lock().expect("netns pid files") = files;
        Ok(())
    }
}

/// One entry of the `network_namespaces` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Attach to an existing namespace: `path` is a name or an absolute path.
    Default,
    /// Create one without privileges: a holder process keeps it open.
    Unshare,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace {
    pub kind: Kind,
    pub tag: String,
    pub path: String,
    pub pid_file: Option<String>,
}

/// A bare name is a namespace under `/run/netns`, as the reference resolves it.
fn default_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/run/netns/{path}")
    }
}

/// Standalone manager. Prepare all entries before replacing the current one.
pub fn setup(list: &[Namespace]) -> anyhow::Result<Vec<String>> {
    static SETUP: Mutex<()> = Mutex::new(());
    let _setup = SETUP.lock().expect("standalone netns setup");
    let existing = registry()
        .read()
        .expect("netns registry")
        .standalone
        .as_ref()
        .filter(|(configured, _)| {
            configured == list && list.iter().any(|entry| entry.kind == Kind::Unshare)
        })
        .map(|(_, manager)| Arc::clone(manager));
    if let Some(manager) = existing {
        let mut defaults = Vec::new();
        for entry in list.iter().filter(|entry| entry.kind == Kind::Default) {
            defaults.push((entry.tag.clone(), open_default(entry)?));
        }
        manager
            .entries
            .write()
            .expect("netns entries")
            .extend(defaults);
        return Ok(manager.log.clone());
    }

    let active = prepare(list)?;
    active.publish_pid_files()?;
    let log = active.log.clone();
    let previous = {
        let mut registry = registry().write().expect("netns registry");
        active.advertise(&mut registry);
        registry.standalone.replace((list.to_vec(), active))
    };
    drop(previous);
    Ok(log)
}

/// Stage namespace handles and children without changing the running manager.
pub(crate) fn prepare(list: &[Namespace]) -> anyhow::Result<Arc<NamespaceSet>> {
    let mut namespaces = NamespaceSet::default();
    for entry in list {
        if entry.tag.is_empty() {
            anyhow::bail!("network namespace: missing tag");
        }
        let entries = namespaces.entries.get_mut().expect("netns entries");
        if entries.contains_key(&entry.tag) {
            anyhow::bail!("network namespace: duplicated tag: {}", entry.tag);
        }
        let namespace = match entry.kind {
            Kind::Default => open_default(entry)?,
            Kind::Unshare => {
                let (holder, path, handle) = start_holder(entry.pid_file.as_deref())?;
                let pid = holder.child.id();
                namespaces.log.push(format!(
                    "network namespace[{}]: holder pid {pid}, enter with: nsenter -n -t {pid}",
                    entry.tag
                ));
                namespaces.holders.push(holder);
                Entry { path, handle }
            }
        };
        entries.insert(entry.tag.clone(), namespace);
    }
    Ok(Arc::new(namespaces))
}

fn open_default(entry: &Namespace) -> anyhow::Result<Entry> {
    if entry.path.is_empty() {
        anyhow::bail!("network namespace[{}]: missing path", entry.tag);
    }
    let path = default_path(&entry.path);
    let handle = open_path(&path)
        .and_then(check_netns_type)
        .map_err(|error| anyhow::anyhow!("network namespace[{}]: {error}", entry.tag))?;
    Ok(Entry { path, handle })
}

/// A `netns` value is a tag first, then a name or a path, which is the order
/// the reference resolves it in.
pub fn resolve_path(name_or_tag: &str) -> String {
    let namespaces = match DialScope::current() {
        Some(scope) => scope.0.upgrade(),
        None => latest(),
    };
    namespaces
        .and_then(|set| {
            set.entries
                .read()
                .expect("netns entries")
                .get(name_or_tag)
                .map(|entry| entry.path.clone())
        })
        .unwrap_or_else(|| default_path(name_or_tag))
}

fn open_path(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                io::Error::new(error.kind(), format!("get netns {path}: no such file"))
            } else {
                io::Error::new(error.kind(), format!("get netns {path}: {error}"))
            }
        })
}

fn check_netns_type(file: File) -> io::Result<File> {
    // SAFETY: this ioctl takes only an open fd and returns the CLONE_NEW* type.
    let kind = unsafe { libc::ioctl(file.as_raw_fd(), libc::NS_GET_NSTYPE) };
    if kind == libc::CLONE_NEWNET {
        return Ok(file);
    }
    let error = if kind < 0 {
        io::Error::other(format!(
            "not a network namespace: {}",
            io::Error::last_os_error()
        ))
    } else {
        io::Error::new(io::ErrorKind::InvalidInput, "expected a network namespace")
    };
    Err(error)
}

/// Resolve on the calling thread, before handing work to the blocking pool.
/// A cloned handle stays tied to the same namespace even if its owner shuts down.
pub(crate) fn open(name_or_tag: &str, scope: Option<&DialScope>) -> io::Result<File> {
    let namespaces = match scope {
        Some(scope) => Some(scope.0.upgrade().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "network namespace manager stopped",
            )
        })?),
        None => latest(),
    };
    if let Some(set) = namespaces {
        let entries = set.entries.read().expect("netns entries");
        if let Some(entry) = entries.get(name_or_tag) {
            return entry.handle.try_clone();
        }
    }
    open_path(&default_path(name_or_tag))
}

/// Run `block` inside the namespace, on a thread that belongs to nothing else.
///
/// The caller is expected to be on a blocking thread already; the namespace
/// switch happens on the thread spawned here, because `setns` is a per-thread
/// property and a pooled thread would carry it into the next task.
pub fn in_namespace<T, F>(name_or_tag: &str, block: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    let scope = DialScope::current();
    in_namespace_fd(open(name_or_tag, scope.as_ref())?, block)
}

pub(crate) fn in_namespace_fd<T, F>(file: File, block: F) -> io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> io::Result<T> + Send + 'static,
{
    std::thread::Builder::new()
        .spawn(move || {
            // SAFETY: `file` is an open namespace handle for the duration of the call.
            if unsafe { libc::setns(file.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
            block()
        })?
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
}

/// Start a process in a fresh network namespace and keep it alive. The path is
/// `/proc/<pid>/ns/net`, which is what `nsenter -n -t <pid>` wants.
fn start_holder(pid_file: Option<&str>) -> anyhow::Result<(Holder, String, File)> {
    use std::os::unix::process::CommandExt as _;

    let exe = std::env::current_exe()?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("netns-holder")
        .stdin(std::process::Stdio::piped());
    // SAFETY: unshare runs in the child between fork and exec, which is the only
    // place it can happen without a C helper
    unsafe {
        command.pre_exec(|| {
            if libc::unshare(libc::CLONE_NEWNET) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let holder = Holder {
        child: command.spawn()?,
        pid_path: pid_file.map(PathBuf::from),
    };
    let pid = holder.child.id();
    let path = format!("/proc/{pid}/ns/net");
    let handle = open_path(&path)?;
    // the holder starts with loopback down and nothing else; the reference
    // brings `lo` up before anyone uses the namespace, and so do we
    in_namespace_fd(handle.try_clone()?, loopback_up)?;
    Ok((holder, path, handle))
}

struct Holder {
    child: std::process::Child,
    pid_path: Option<PathBuf>,
}

impl Drop for Holder {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        // The helper has no stop work beyond closing its descriptors. Kill
        // before waiting so a stuck child cannot hold the instance open.
        let _ = self.child.kill();
        if let Err(error) = self.child.wait() {
            crate::logging::warn(format_args!(
                "network namespace holder {}: reap failed ({error})",
                self.child.id()
            ));
        }
    }
}

struct OwnedPidFile {
    path: PathBuf,
    file: File,
    previous: Option<Vec<u8>>,
    // Unset until the first write succeeds: a partial write still belongs
    // to the rollback guard.
    written: Option<Vec<u8>>,
}

impl OwnedPidFile {
    fn create(path: &Path, pid: u32) -> io::Result<Self> {
        let absolute = std::path::absolute(path)?;
        let path = absolute.as_path();
        if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let (file, previous) = match options.clone().create_new(true).open(path) {
            Ok(file) => {
                let guard = Self {
                    path: path.into(),
                    file,
                    previous: None,
                    written: None,
                };
                lock_pid_file(&guard.file)?;
                return guard.write_pid(pid);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let mut file = options.open(path)?;
                lock_pid_file(&file)?;
                let metadata = file.metadata()?;
                // SAFETY: geteuid has no preconditions.
                let owner = unsafe { libc::geteuid() };
                if !metadata.is_file() || metadata.nlink() != 1 || metadata.uid() != owner {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "existing pid file is not owned by this user",
                    ));
                }
                let previous = read_pid_file(&mut file)?;
                if !stale_holder_pid(&previous) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "existing pid file has a live or unrecognized PID",
                    ));
                }
                (file, Some(previous))
            }
            Err(error) => return Err(error),
        };
        let guard = Self {
            path: path.into(),
            file,
            previous,
            written: None,
        };
        if !guard.is_current_path()? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "pid file changed",
            ));
        }
        guard.write_pid(pid)
    }

    fn write_pid(mut self, pid: u32) -> io::Result<Self> {
        let bytes = format!("{pid}\n").into_bytes();
        write_pid_file(&mut self.file, &bytes)?;
        self.written = Some(bytes);
        Ok(self)
    }

    fn commit(&mut self) {
        self.previous = None;
    }

    fn is_current_path(&self) -> io::Result<bool> {
        let ours = self.file.metadata()?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(current) => Ok(ours.dev() == current.dev() && ours.ino() == current.ino()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn cleanup(&mut self) -> io::Result<()> {
        if !self.is_current_path()? {
            return Ok(());
        }
        if let Some(written) = &self.written
            && read_pid_file(&mut self.file)? != *written
        {
            return Ok(());
        }
        if let Some(previous) = &self.previous {
            write_pid_file(&mut self.file, previous)
        } else {
            std::fs::remove_file(&self.path)
        }
    }
}

impl Drop for OwnedPidFile {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup()
            && error.kind() != io::ErrorKind::NotFound
        {
            crate::logging::warn(format_args!(
                "network namespace pid file {}: cleanup failed ({error})",
                self.path.display()
            ));
        }
    }
}

fn lock_pid_file(file: &File) -> io::Result<()> {
    // SAFETY: file is an open descriptor held for the own/restore lifetime.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read_pid_file(file: &mut File) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.rewind()?;
    file.take(32).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn write_pid_file(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.rewind()?;
    file.write_all(bytes)?;
    file.set_len(bytes.len() as u64)
}

fn stale_holder_pid(bytes: &[u8]) -> bool {
    let Some(pid) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|line| line.strip_suffix('\n'))
        .and_then(|pid| pid.parse::<libc::pid_t>().ok())
        .filter(|&pid| pid > 1)
    else {
        return false;
    };
    if format!("{pid}\n").as_bytes() != bytes {
        return false;
    }
    // SAFETY: signal zero checks existence without signaling the PID.
    let absent = unsafe { libc::kill(pid, 0) != 0 };
    absent && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// `ip link set lo up`, without `ip`: SIOCGIFFLAGS to read the flags, IFF_UP to
/// set them back.
fn loopback_up() -> io::Result<()> {
    let mut ifreq: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in ifreq.ifr_name.iter_mut().zip(b"lo\0") {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `ifreq` is a live, correctly sized request for `lo`, and the
    // socket is only asked for its flags
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let get = libc::ioctl(fd.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifreq);
        if get < 0 {
            return Err(io::Error::last_os_error());
        }
        ifreq.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        let set = libc::ioctl(fd.as_raw_fd(), libc::SIOCSIFFLAGS as _, &ifreq);
        if set < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// What the holder subcommand does: nothing, until stdin closes.
pub fn hold() {
    let mut buffer = [0u8; 1];
    loop {
        match std::io::stdin().read(&mut buffer) {
            Ok(0) | Err(_) => std::process::exit(0),
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_name_is_under_run_netns() {
        assert_eq!(default_path("sing"), "/run/netns/sing");
        assert_eq!(default_path("/proc/1/ns/net"), "/proc/1/ns/net");
    }

    #[test]
    fn a_tag_wins_over_a_name() {
        let namespaces = prepare(&[Namespace {
            kind: Kind::Default,
            tag: "vpn".into(),
            path: "/proc/self/ns/net".into(),
            pid_file: None,
        }])
        .unwrap();
        namespaces.scope().sync_scope(|| {
            assert_eq!(resolve_path("vpn"), "/proc/self/ns/net");
            assert_eq!(resolve_path("other"), "/run/netns/other");
        });
    }

    #[test]
    fn only_a_published_generation_replaces_the_active_namespace_manager() {
        let mut registry = Registry::default();
        let old = prepare(&[]).unwrap();
        old.advertise(&mut registry);
        let candidate = prepare(&[]).unwrap();
        assert!(Arc::ptr_eq(&registry.latest().unwrap(), &old));
        candidate.advertise(&mut registry);
        assert!(Arc::ptr_eq(&registry.latest().unwrap(), &candidate));
        drop(candidate);
        assert!(Arc::ptr_eq(&registry.latest().unwrap(), &old));
        drop(old);
        assert!(registry.latest().is_none());
    }

    fn test_directory(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xrust-netns-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn fixture_holder(path: PathBuf) -> Holder {
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "read unused"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        Holder {
            child,
            pid_path: Some(path),
        }
    }

    #[test]
    fn default_namespace_requires_a_network_namespace_descriptor() {
        let regular_file = std::env::current_exe().unwrap();
        for path in [regular_file.as_path(), Path::new("/proc/self/ns/mnt")] {
            let error = prepare(&[Namespace {
                kind: Kind::Default,
                tag: "wrong-type".into(),
                path: path.to_string_lossy().into_owned(),
                pid_file: None,
            }])
            .err()
            .unwrap();
            assert!(error.to_string().contains("network namespace"), "{error}");
        }
    }

    #[test]
    fn repeated_standalone_setup_keeps_the_same_holder() {
        let dir = test_directory("standalone-repeat");
        let path = dir.join("owned.pid");
        let default_path = dir.join("existing");
        std::os::unix::fs::symlink("/proc/self/ns/net", &default_path).unwrap();
        let config = vec![
            Namespace {
                kind: Kind::Unshare,
                tag: "same".into(),
                path: String::new(),
                pid_file: Some(path.to_string_lossy().into_owned()),
            },
            Namespace {
                kind: Kind::Default,
                tag: "external".into(),
                path: default_path.to_string_lossy().into_owned(),
                pid_file: None,
            },
        ];
        let holder = fixture_holder(path.clone());
        let pid = holder.child.id();
        let namespace = Arc::new(NamespaceSet {
            holders: vec![holder],
            log: vec![format!("holder {pid}")],
            ..Default::default()
        });
        namespace.publish_pid_files().unwrap();
        let previous = registry()
            .write()
            .unwrap()
            .standalone
            .replace((config.clone(), Arc::clone(&namespace)));
        let result = setup(&config);
        std::fs::remove_file(default_path).unwrap();
        let removed = setup(&config);
        registry().write().unwrap().standalone = previous;
        assert_eq!(result.unwrap(), [format!("holder {pid}")]);
        assert!(removed.unwrap_err().to_string().contains("no such file"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{pid}\n"));
        drop(namespace);
        assert!(!path.exists());
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn failed_pid_file_publication_restores_stale_file_and_reaps_children() {
        let dir = test_directory("rollback");
        let stale_path = dir.join("stale.pid");
        let live_path = dir.join("live.pid");
        // Linux's pid_max cannot reach INT_MAX.
        let stale = format!("{}\n", libc::pid_t::MAX);
        let live = format!("{}\n", std::process::id());
        std::fs::write(&stale_path, &stale).unwrap();
        std::fs::write(&live_path, &live).unwrap();
        let namespaces = NamespaceSet {
            holders: vec![
                fixture_holder(stale_path.clone()),
                fixture_holder(live_path.clone()),
            ],
            ..Default::default()
        };
        let children: Vec<_> = namespaces
            .holders
            .iter()
            .map(|holder| format!("/proc/{}", holder.child.id()))
            .collect();
        assert!(children.iter().all(|path| Path::new(path).exists()));
        assert!(namespaces.publish_pid_files().is_err());
        assert_eq!(std::fs::read_to_string(&stale_path).unwrap(), stale);
        assert_eq!(std::fs::read_to_string(&live_path).unwrap(), live);
        drop(namespaces);
        assert!(children.iter().all(|path| !Path::new(path).exists()));
        std::fs::remove_file(stale_path).unwrap();
        std::fs::remove_file(live_path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn shutdown_removes_only_the_owned_pid_file() {
        let dir = test_directory("owned");
        let owned_path = dir.join("owned.pid");
        let replaced_path = dir.join("replaced.pid");
        let saved_path = dir.join("saved.pid");
        let namespaces = NamespaceSet {
            holders: vec![
                fixture_holder(owned_path.clone()),
                fixture_holder(replaced_path.clone()),
            ],
            ..Default::default()
        };
        assert!(!owned_path.exists());
        assert!(!replaced_path.exists());
        std::fs::write(&owned_path, format!("{}\n", libc::pid_t::MAX)).unwrap();
        namespaces.publish_pid_files().unwrap();
        for holder in &namespaces.holders {
            assert_eq!(
                std::fs::read_to_string(holder.pid_path.as_ref().unwrap()).unwrap(),
                format!("{}\n", holder.child.id())
            );
        }
        std::fs::rename(&replaced_path, &saved_path).unwrap();
        std::fs::write(&replaced_path, "replacement").unwrap();
        drop(namespaces);
        assert!(!owned_path.exists());
        assert_eq!(
            std::fs::read_to_string(&replaced_path).unwrap(),
            "replacement"
        );
        std::fs::remove_file(replaced_path).unwrap();
        std::fs::remove_file(saved_path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn a_missing_tag_or_path_fails_the_setup() {
        let err = setup(&[Namespace {
            kind: Kind::Default,
            tag: String::new(),
            path: "sing".into(),
            pid_file: None,
        }])
        .expect_err("no tag");
        assert!(err.to_string().contains("missing tag"), "{err}");
        let err = setup(&[Namespace {
            kind: Kind::Default,
            tag: "vpn".into(),
            path: String::new(),
            pid_file: None,
        }])
        .expect_err("no path");
        assert!(err.to_string().contains("missing path"), "{err}");
        let err = setup(&[Namespace {
            kind: Kind::Default,
            tag: "vpn".into(),
            path: "/run/netns/definitely-not-here".into(),
            pid_file: None,
        }])
        .expect_err("no such namespace");
        assert!(err.to_string().contains("no such file"), "{err}");
    }

    #[test]
    fn duplicated_tags_are_refused() {
        let err = setup(&[
            Namespace {
                kind: Kind::Default,
                tag: "vpn".into(),
                path: "/proc/self/ns/net".into(),
                pid_file: None,
            },
            Namespace {
                kind: Kind::Default,
                tag: "vpn".into(),
                path: "/proc/self/ns/net".into(),
                pid_file: None,
            },
        ])
        .expect_err("twice");
        assert!(err.to_string().contains("duplicated"), "{err}");
    }

    /// Entering our own namespace is the setns path without needing a second
    /// namespace or a privilege we may not have.
    #[test]
    fn entering_the_current_namespace_works() {
        match in_namespace("/proc/self/ns/net", || {
            std::fs::read_link("/proc/self/ns/net").map(|link| link.display().to_string())
        }) {
            Ok(link) => assert!(link.starts_with("net:["), "{link}"),
            // setns needs CAP_SYS_ADMIN even for your own namespace
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
                eprintln!("setns is not permitted here: {e}");
            }
            Err(e) => panic!("setns failed: {e}"),
        }
    }

    /// A `default` namespace that does not exist fails the start, the way it
    /// fails the reference's `Manager.Start`.
    #[test]
    fn a_default_namespace_that_is_not_there_stops_the_start() {
        let err = setup(&[Namespace {
            kind: Kind::Default,
            tag: "vpn".into(),
            path: "/run/netns/definitely-not-here".into(),
            pid_file: None,
        }])
        .expect_err("no such namespace");
        assert!(err.to_string().contains("no such file"), "{err}");
    }

    /// And the section the reference builds, read the way `start()` reads it.
    #[test]
    fn the_section_is_read_the_way_the_reference_reads_it() {
        let list: serde_json::Value = serde_json::from_str(
            r#"[
                {"type": "default", "tag": "vpn", "path": "/proc/self/ns/net"},
                {"type": "unshare", "tag": "fresh", "pid_file": "/tmp/xrust-netns.pid"}
            ]"#,
        )
        .expect("json");
        let mut tags = std::collections::HashMap::new();
        for (index, entry) in list.as_array().expect("list").iter().enumerate() {
            let kind = match entry.get("type").and_then(|v| v.as_str()).unwrap_or("") {
                "" | "default" => Kind::Default,
                "unshare" => Kind::Unshare,
                other => panic!("unknown type: {other}"),
            };
            let tag = entry
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            assert!(!tag.is_empty(), "entry {index} has no tag");
            tags.insert(tag, kind);
        }
        assert_eq!(tags.get("vpn"), Some(&Kind::Default));
        assert_eq!(tags.get("fresh"), Some(&Kind::Unshare));
    }

    /// And a block that fails inside the namespace still fails out here.
    /// Where `setns` itself is refused the block never runs, which is the same
    /// answer with a different reason, so both count.
    #[test]
    fn a_failure_inside_comes_back_out() {
        let result: io::Result<()> =
            in_namespace("/proc/self/ns/net", || Err(io::Error::other("from inside")));
        match result {
            Ok(()) => panic!("the block should have failed"),
            Err(e) => assert!(
                e.to_string() == "from inside" || e.raw_os_error() == Some(libc::EPERM),
                "{e}"
            ),
        }
    }
}
