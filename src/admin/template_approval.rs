//! Owner-side template publication. The trust pin must come from the installation,
//! independently of both the requested template and the evidence directory.
use std::{fs::File, io::Read, path::Path};

use chrono::{DateTime, Utc};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{AdminError, BootstrapSpec, BootstrapTemplate};

const ED25519_SPKI: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const MAX_STATEMENT: u64 = 16 * 1024;
const MAX_REPORT: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    schema: String,
    tenant_id: Uuid,
    template: BootstrapTemplate,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    sbom_digest: String,
    scan_report_digest: String,
    startup_report_digest: String,
    scan_result: String,
    startup_result: String,
}

/// Only this projection can be persisted or printed. It cannot authorize a write.
#[derive(Debug, Serialize, Clone)]
pub struct ApprovalReceipt {
    signer_digest: String,
    statement_digest: String,
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    sbom_digest: String,
    scan_report_digest: String,
    startup_report_digest: String,
}

/// Deliberately not deserializable. The owner write requires a verified decision,
/// bound to immutable template content and rechecked against the database clock.
pub struct TemplateApproval {
    tenant: Uuid,
    template: BootstrapTemplate,
    receipt: ApprovalReceipt,
}

impl TemplateApproval {
    pub fn verify(
        spec: &BootstrapSpec,
        directory: &Path,
        signer_pin: &str,
    ) -> Result<Self, AdminError> {
        let files = Evidence::open(directory).map_err(unavailable)?;
        let spki = files.small("signer.der", 44)?;
        if spki.len() != 44 || !spki.starts_with(ED25519_SPKI) || digest(&spki) != signer_pin {
            return Err(AdminError::Invalid(
                "template approval signer is not trusted",
            ));
        }
        let raw = files.small("approval.json", MAX_STATEMENT)?;
        let signature = files.small("approval.sig", 64)?;
        UnparsedPublicKey::new(&ED25519, &spki[ED25519_SPKI.len()..])
            .verify(&raw, &signature)
            .map_err(|_| AdminError::Invalid("invalid template approval signature"))?;
        let statement: Statement = serde_json::from_slice(&raw)
            .map_err(|_| AdminError::Invalid("invalid template approval statement"))?;
        if statement.schema != "knotsandbox.template-approval.v1"
            || statement.scan_result != "PASS"
            || statement.startup_result != "PASS"
        {
            return Err(AdminError::Invalid("template certification did not pass"));
        }
        let approval = Self {
            tenant: statement.tenant_id,
            template: statement.template,
            receipt: ApprovalReceipt {
                signer_digest: signer_pin.to_owned(),
                statement_digest: digest(&raw),
                issued_at: statement.issued_at,
                expires_at: statement.expires_at,
                sbom_digest: statement.sbom_digest,
                scan_report_digest: statement.scan_report_digest,
                startup_report_digest: statement.startup_report_digest,
            },
        };
        approval.check(spec, Utc::now())?;
        for (name, expected) in [
            ("sbom", &approval.receipt.sbom_digest),
            ("scan-report", &approval.receipt.scan_report_digest),
            ("startup-report", &approval.receipt.startup_report_digest),
        ] {
            let mut hash = Sha256::new();
            files.copy(name, MAX_REPORT, &mut hash)?;
            if &format!("sha256:{}", hex::encode(hash.finalize())) != expected {
                return Err(AdminError::Invalid("template evidence digest mismatch"));
            }
        }
        approval.check(spec, Utc::now())?;
        Ok(approval)
    }

    pub fn receipt(&self) -> &ApprovalReceipt {
        &self.receipt
    }

    pub(super) fn check(&self, spec: &BootstrapSpec, now: DateTime<Utc>) -> Result<(), AdminError> {
        if self.tenant != spec.tenant.id || self.template != spec.approved_template {
            return Err(AdminError::Invalid(
                "template approval does not match this tenant and version",
            ));
        }
        if self.receipt.issued_at > now || self.receipt.expires_at <= now {
            return Err(AdminError::Invalid(
                "template approval is outside its validity window",
            ));
        }
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn unavailable(_: std::io::Error) -> AdminError {
    AdminError::Invalid("template evidence unavailable, empty or outside size limits")
}

struct Evidence(File);

impl Evidence {
    #[cfg(unix)]
    fn open(path: &Path) -> std::io::Result<Self> {
        use nix::{
            fcntl::{OFlag, open, openat},
            sys::stat::Mode,
        };
        use std::path::Component;
        let flags = OFlag::O_DIRECTORY
            | OFlag::O_RDONLY
            | OFlag::O_NOFOLLOW
            | OFlag::O_NONBLOCK
            | OFlag::O_CLOEXEC;
        let mut dir = open(
            if path.is_absolute() { "/" } else { "." },
            flags,
            Mode::empty(),
        )?;
        if path.as_os_str().is_empty() {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => {
                    dir = openat(&dir, Path::new(name), flags, Mode::empty())?
                }
                _ => return Err(std::io::ErrorKind::InvalidInput.into()),
            }
        }
        Ok(Self(dir.into()))
    }

    #[cfg(unix)]
    fn file(&self, name: &str) -> std::io::Result<File> {
        use nix::{
            fcntl::{OFlag, openat},
            sys::stat::Mode,
        };
        let flags = OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC;
        Ok(openat(&self.0, name, flags, Mode::empty())?.into())
    }

    #[cfg(not(unix))]
    fn open(_: &Path) -> std::io::Result<Self> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    #[cfg(not(unix))]
    fn file(&self, _: &str) -> std::io::Result<File> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn small(&self, name: &str, limit: u64) -> Result<Vec<u8>, AdminError> {
        let mut bytes = Vec::new();
        self.copy(name, limit, &mut bytes)?;
        Ok(bytes)
    }

    fn copy(
        &self,
        name: &str,
        limit: u64,
        sink: &mut impl std::io::Write,
    ) -> Result<(), AdminError> {
        let file = self.file(name).map_err(unavailable)?;
        let meta = file.metadata().map_err(unavailable)?;
        if !meta.is_file() || !(1..=limit).contains(&meta.len()) {
            return Err(AdminError::Invalid(
                "template evidence must be a bounded nonempty regular file",
            ));
        }
        let actual = std::io::copy(&mut file.take(limit + 1), sink).map_err(unavailable)?;
        if actual != meta.len() {
            return Err(AdminError::Invalid(
                "template evidence size changed during verification",
            ));
        }
        Ok(())
    }
}
