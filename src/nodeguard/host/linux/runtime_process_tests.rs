//! Exercise the process part of host capture with Linux procfs and pidfds.
//! No real Kata VM or kubelet cgroup is created by these tests.
use super::*;
use std::process::{Child, Command, Stdio};

struct Runtime {
    children: Vec<Child>,
    profile: HostProfile,
}

impl Drop for Runtime {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Runtime {
    fn start() -> anyhow::Result<Self> {
        fn executable(path: &str) -> anyhow::Result<PinnedFile> {
            let path = std::fs::canonicalize(path)?;
            Ok(PinnedFile {
                sha256: digest_file(&path)?,
                path,
            })
        }
        let unused = PinnedFile {
            path: "/unused".into(),
            sha256: "0".repeat(64),
        };
        let mut runtime = Self {
            children: vec![],
            profile: HostProfile {
                protocol: 1,
                runtime_handler: "kata-qemu".into(),
                containerd_version: "2.3.5".into(),
                qemu: executable("/usr/bin/sleep")?,
                virtiofs: executable("/usr/bin/cat")?,
                shim: executable("/bin/sh")?,
                kata_configuration: unused.clone(),
                containerd_configuration: unused.clone(),
                kubelet_configuration: unused.clone(),
                kubelet_environment: unused,
                image_observation: None,
            },
        };
        for (file, args) in [
            (&runtime.profile.qemu, &["20"][..]),
            (&runtime.profile.virtiofs, &[]),
            (&runtime.profile.shim, &["-c", "read line"]),
        ] {
            runtime.children.push(
                Command::new(&file.path)
                    .args(args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()?,
            );
        }
        Ok(runtime)
    }

    fn pids(&self) -> BTreeSet<u32> {
        self.children.iter().map(Child::id).collect()
    }
}

#[test]
fn vm_pid_must_name_the_hypervisor_even_when_all_roles_are_present() -> anyhow::Result<()> {
    let runtime = Runtime::start()?;
    let pids = runtime.pids();
    let vm = runtime.children[0].id();
    let valid = pin_runtime_processes(&runtime.profile, vm, &pids)?;
    assert_eq!(valid.len(), 3);
    assert!(valid.iter().all(|p| p.fd.is_some()));
    assert!(pin_runtime_processes(&runtime.profile, vm, &BTreeSet::from([vm])).is_err());
    let mut extra = pids.clone();
    extra.insert(std::process::id());
    assert!(pin_runtime_processes(&runtime.profile, vm, &extra).is_err());
    for other in &runtime.children[1..] {
        assert!(matches!(
            pin_runtime_processes(&runtime.profile, other.id(), &pids),
            Err(GuardError::IdentityMismatch)
        ));
    }
    Ok(())
}

fn characters_read() -> anyhow::Result<u64> {
    let io = std::fs::read_to_string("/proc/thread-self/io")?;
    let value = io
        .lines()
        .find_map(|line| line.strip_prefix("rchar: "))
        .ok_or_else(|| anyhow::anyhow!("per-thread read counter missing"))?;
    Ok(value.parse()?)
}

#[test]
fn one_capture_reads_each_live_executable_once_and_rejects_a_stale_digest() -> anyhow::Result<()> {
    let mut runtime = Runtime::start()?;
    let pids = runtime.pids();
    let vm = runtime.children[0].id();
    let mut size = 0;
    for file in [
        &runtime.profile.qemu,
        &runtime.profile.virtiofs,
        &runtime.profile.shim,
    ] {
        size += std::fs::metadata(&file.path)?.len();
    }
    let before = characters_read()?;
    let pinned = pin_runtime_processes(&runtime.profile, vm, &pids)?;
    let bytes = characters_read()? - before;
    // Count reads including page-cache hits. Allow procfs status and the
    // counters themselves, with no allowance for a second executable scan.
    eprintln!("runtime executable bytes={size}, per-thread rchar delta={bytes}");
    assert!((size..=size + 16 * 1024).contains(&bytes));
    assert_eq!(pinned.len(), 3);
    runtime.profile.shim.sha256 = "0".repeat(64);
    assert!(matches!(
        pin_runtime_processes(&runtime.profile, vm, &pids),
        Err(GuardError::IdentityMismatch)
    ));
    Ok(())
}

#[test]
fn restoration_must_not_treat_a_live_process_with_changed_role_as_exited() -> anyhow::Result<()> {
    let runtime = Runtime::start()?;
    let vm = runtime.children[0].id();
    let pins = pin_runtime_processes(&runtime.profile, vm, &runtime.pids())?;
    let mut recorded = pins
        .iter()
        .find(|p| p.identity.pid == vm)
        .ok_or_else(|| anyhow::anyhow!("missing hypervisor"))?
        .identity
        .clone();
    let restored = restore_process(&recorded, &runtime.profile)?;
    assert_eq!(restored.identity, recorded);
    restored.require_live()?;
    recorded.role = ProcessRole::Shim;
    assert!(matches!(
        restore_process(&recorded, &runtime.profile),
        Err(GuardError::IdentityMismatch)
    ));
    Ok(())
}
