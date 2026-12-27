//! The supported CPU guest is shipped in kata-go-static-4.2.0-amd64.tar.zst
//! (deploy/cluster/versions.lock.json). The configuration digest covers the
//! shipped configuration-qemu.toml after deploy/cluster/configure-kata.py.
use super::{GuardError, PinnedFile};
use rustix::fs::{Mode, OFlags, openat, readlinkat};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, Metadata, symlink_metadata},
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

const CONFIG: &str = "/etc/kata-containers/configuration-qemu.toml";
const CONFIG_SHA: &str = "7fd5fdd1fb3565b256d4a1554c0edd72686ccb458885bdc44f94db45fc6d5bfb";

pub(super) fn require_profile(config: &PinnedFile) -> Result<(), GuardError> {
    require(config.path.as_os_str() == CONFIG && config.sha256 == CONFIG_SHA)
}

fn require(ok: bool) -> Result<(), GuardError> {
    ok.then_some(()).ok_or(GuardError::IdentityMismatch)
}

// Keep every original inode alive, including the official one-hop aliases.
// Never follow a link to decide which file to hash.
struct Pin {
    path: PathBuf,
    file: File,
    original: Metadata,
}

impl Pin {
    fn new(path: PathBuf, file: File) -> Result<Self, GuardError> {
        let original = file.metadata()?;
        require(original.uid() == 0 && (original.is_symlink() || original.mode() & 0o022 == 0))?;
        Ok(Self {
            path,
            file,
            original,
        })
    }

    fn child(&self, name: &str, flags: OFlags) -> Result<Self, GuardError> {
        let fd = openat(
            &self.file,
            name,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        Self::new(self.path.join(name), fd.into())
    }

    fn link(&self, alias: &str, target: &str) -> Result<Self, GuardError> {
        let pin = self.child(alias, OFlags::PATH)?;
        require(pin.original.is_symlink())?;
        let actual = readlinkat(&pin.file, "", Vec::new()).map_err(io::Error::from)?;
        require(actual.to_bytes() == target.as_bytes())?;
        Ok(pin)
    }

    fn payload(&self, name: &str, size: u64, digest: &str) -> Result<Self, GuardError> {
        let pin = self.child(name, OFlags::RDONLY)?;
        require(pin.original.is_file() && pin.original.len() == size)?;
        let mut hash = Sha256::new();
        let count = io::copy(&mut (&pin.file).take(size + 1), &mut hash)?;
        require(count == size && hex::encode(hash.finalize()) == digest)?;
        Ok(pin)
    }

    fn check(&self) -> Result<(), GuardError> {
        let now = symlink_metadata(&self.path)?;
        let was = &self.original;
        require(
            now.dev() == was.dev()
                && now.ino() == was.ino()
                && now.uid() == was.uid()
                && now.mode() == was.mode(),
        )?;
        // Sibling creation may change a directory's timestamps. For the
        // payloads ctime also detects same-length writes with restored mtime.
        require(
            was.is_dir()
                || (now.len() == was.len()
                    && now.ctime() == was.ctime()
                    && now.ctime_nsec() == was.ctime_nsec()
                    && now.mtime() == was.mtime()
                    && now.mtime_nsec() == was.mtime_nsec()),
        )
    }
}

pub(super) struct Guest {
    pins: Vec<Pin>,
    rejected: AtomicBool,
}

impl Guest {
    pub(super) fn verify() -> Result<Self, GuardError> {
        let root = Pin::new(Path::new("/").into(), File::open("/")?)?;
        let dir = OFlags::RDONLY | OFlags::DIRECTORY;
        let etc = root.child("etc", dir)?;
        let config_dir = etc.child("kata-containers", dir)?;
        let config = config_dir.payload("configuration-qemu.toml", 32_092, CONFIG_SHA)?;
        let opt = root.child("opt", dir)?;
        let kata = opt.child("kata", dir)?;
        let share = kata.child("share", dir)?;
        let guest = share.child("kata-containers", dir)?;
        let kernel = "vmlinux-6.18.35-202";
        let image = "kata-ubuntu-resolute.image";
        let kernel_link = guest.link("vmlinux.container", kernel)?;
        let image_link = guest.link("kata-containers.img", image)?;
        let kernel_file = guest.payload(
            kernel,
            40_855_000,
            "3c67b1a08c4a54e8e989ba844448a9f75f5511302e63da9f09e0facf4b4741c0",
        )?;
        let image_file = guest.payload(
            image,
            268_435_456,
            "c9f423489ed7d58f429e7c6a354d2d4f4879fd630e710b728495b46ef16287e1",
        )?;
        let verified = Self {
            pins: vec![
                root,
                etc,
                config_dir,
                config,
                opt,
                kata,
                share,
                guest,
                kernel_link,
                image_link,
                kernel_file,
                image_file,
            ],
            rejected: AtomicBool::new(false),
        };
        verified.check()?;
        Ok(verified)
    }

    pub(super) fn check(&self) -> Result<(), GuardError> {
        require(!self.rejected.load(Ordering::Acquire))?;
        if let Err(error) = self.pins.iter().try_for_each(Pin::check) {
            self.rejected.store(true, Ordering::Release);
            return Err(error);
        }
        require(!self.rejected.load(Ordering::Acquire))
    }

    #[cfg(test)]
    pub(super) fn test_fixture() -> Self {
        match std::env::current_exe().and_then(Self::test_file) {
            Ok(guest) => guest,
            Err(error) => panic!("could not pin the test executable for guest checks: {error}"),
        }
    }

    #[cfg(test)]
    pub(super) fn test_file(path: PathBuf) -> io::Result<Self> {
        let file = File::open(&path)?;
        let original = file.metadata()?;
        Ok(Self {
            pins: vec![Pin {
                path,
                file,
                original,
            }],
            rejected: AtomicBool::new(false),
        })
    }
}
