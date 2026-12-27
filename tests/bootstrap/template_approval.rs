use std::{fs, path::Path, process::Command};

use super::{AdminError, BootstrapSpec, TemplateApproval, spec};
use chrono::{Duration, Utc};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn command(dir: &Path, input: &BootstrapSpec) -> anyhow::Result<Command> {
    let file = dir.join("bootstrap.json");
    fs::write(&file, serde_json::to_vec(input)?)?;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sandbox-admin"));
    cmd.env_clear().arg("--file").arg(file);
    Ok(cmd)
}

#[test]
#[ignore = "requires a disposable, migrated owner database"]
fn bootstrap_cannot_approve_a_template_without_evidence() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let result = command(dir.path(), &spec())?
        .arg("--apply")
        .env(
            "SANDBOX_ADMIN_DATABASE_URL",
            std::env::var("TEST_MIGRATION_DATABASE_URL")?,
        )
        .output()?;
    assert!(
        !result.status.success(),
        "unsigned template was accepted by sandbox-admin --apply"
    );
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("signed template approval is required")
    );
    Ok(())
}

fn digest(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

pub(super) struct Evidence {
    dir: tempfile::TempDir,
    key: Ed25519KeyPair,
    pin: String,
    statement: Value,
}

impl Evidence {
    pub(super) fn issue(input: &BootstrapSpec) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let mut spki = hex::decode("302a300506032b6570032100").unwrap();
        spki.extend_from_slice(key.public_key().as_ref());
        fs::write(dir.path().join("signer.der"), &spki).unwrap();
        let report = |filename: &str| {
            let body = format!(
                "PRIVATE_REPORT_MARKER: {filename} for {}",
                input.approved_template.image_digest
            );
            fs::write(dir.path().join(filename), &body).unwrap();
            digest(body.as_bytes())
        };
        let statement = json!({
            "schema":"knotsandbox.template-approval.v1",
            "tenant_id":input.tenant.id,
            "template":input.approved_template,
            "issued_at":Utc::now()-Duration::seconds(30),
            "expires_at":Utc::now()+Duration::minutes(10),
            "sbom_digest":report("sbom"),
            "scan_report_digest":report("scan-report"),
            "startup_report_digest":report("startup-report"),
            "scan_result":"PASS",
            "startup_result":"PASS"
        });
        let proof = Self {
            dir,
            key,
            pin: digest(&spki),
            statement,
        };
        proof.sign(&serde_json::to_vec(&proof.statement).unwrap());
        proof
    }

    pub(super) fn path(&self) -> std::path::PathBuf {
        self.dir.path().canonicalize().unwrap()
    }
    pub(super) fn pin(&self) -> &str {
        &self.pin
    }
    fn sign(&self, bytes: &[u8]) {
        fs::write(self.path().join("approval.json"), bytes).unwrap();
        fs::write(
            self.path().join("approval.sig"),
            self.key.sign(bytes).as_ref(),
        )
        .unwrap();
    }
    fn cli(&self, input: &BootstrapSpec) -> Command {
        let mut cmd = command(self.dir.path(), input).unwrap();
        cmd.arg("--template-evidence")
            .arg(self.path())
            .env("SANDBOX_TEMPLATE_SIGNER_SHA256", &self.pin);
        cmd
    }
}

#[test]
fn validation_distinguishes_spec_only_from_failed_approval() -> anyhow::Result<()> {
    let input = spec();
    let proof = Evidence::issue(&input);
    let validate = || -> anyhow::Result<Command> {
        let mut cmd = command(&proof.path(), &input)?;
        cmd.arg("--validate-only");
        Ok(cmd)
    };
    let result = validate()?.output()?;
    assert!(result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout)?;
    assert_eq!(report["database_checked"], false);
    assert!(report.get("template_approval").is_some_and(Value::is_null));
    for result in [
        validate()?
            .arg("--template-evidence")
            .arg(proof.path())
            .output()?,
        validate()?
            .arg("--template-signer-sha256")
            .arg(proof.pin())
            .output()?,
        proof
            .cli(&input)
            .arg("--validate-only")
            .env("SANDBOX_TEMPLATE_SIGNER_SHA256", digest(b"other key"))
            .output()?,
    ] {
        assert!(!result.status.success() && result.stdout.is_empty());
        let err = String::from_utf8_lossy(&result.stderr);
        assert!(err.contains("template approval"));
        assert!(!err.contains("PRIVATE_REPORT_MARKER") && !err.contains(proof.pin()));
    }
    Ok(())
}

#[test]
fn signed_decisions_bind_the_complete_template_and_both_verdicts() -> anyhow::Result<()> {
    let input = spec();
    let proof = Evidence::issue(&input);
    let verify = || TemplateApproval::verify(&input, &proof.path(), proof.pin());
    verify()?;
    for (key, value) in [
        ("/tenant_id", json!(uuid::Uuid::new_v4())),
        ("/template/id", json!(uuid::Uuid::new_v4())),
        ("/template/name", json!("new-template")),
        ("/template/version", json!(2)),
        ("/template/image_ref", json!("registry.example.test/other")),
        ("/template/image_digest", json!(digest(b"other image"))),
        ("/template/runner_version", json!("1.0.1")),
        ("/template/workload_profile", json!("PERSISTENT_SERVICE")),
        ("/scan_result", json!("FAIL")),
        ("/startup_result", json!("UNKNOWN")),
        ("/issued_at", json!(Utc::now() + Duration::minutes(1))),
        ("/expires_at", json!(Utc::now() - Duration::seconds(1))),
        ("/schema", json!("knotsandbox.template-approval.v2")),
    ] {
        let mut altered = proof.statement.clone();
        if key == "/template/workload_profile" {
            altered["template"]["workload_profile"] = value;
        } else {
            *altered.pointer_mut(key).unwrap() = value;
        }
        proof.sign(&serde_json::to_vec(&altered)?);
        assert!(verify().is_err(), "accepted change to {key}");
    }
    let valid = serde_json::to_string(&proof.statement)?;
    for extra in [r#""scan_result":"FAIL","#, r#""unknown":true,"#] {
        let mut ambiguous = valid.clone();
        ambiguous.insert_str(1, extra);
        proof.sign(ambiguous.as_bytes());
        assert!(matches!(
            verify(),
            Err(AdminError::Invalid("invalid template approval statement"))
        ));
    }
    proof.sign(valid.as_bytes());
    fs::write(proof.path().join("approval.json"), format!("{valid}\n"))?;
    assert!(matches!(
        verify(),
        Err(AdminError::Invalid("invalid template approval signature"))
    ));
    Ok(())
}

#[test]
#[cfg(unix)]
fn reports_must_be_intact_bounded_regular_files_under_the_evidence_directory() -> anyhow::Result<()>
{
    use std::os::unix::fs::symlink;
    let input = spec();
    let proof = Evidence::issue(&input);
    let verify = || TemplateApproval::verify(&input, &proof.path(), proof.pin());
    for name in ["sbom", "scan-report", "startup-report"] {
        let path = proof.path().join(name);
        let original = fs::read(&path)?;
        fs::write(&path, b"changed")?;
        assert!(matches!(
            verify(),
            Err(AdminError::Invalid("template evidence digest mismatch"))
        ));
        fs::write(&path, &original)?;
        fs::rename(&path, proof.path().join("original"))?;
        assert!(verify().is_err());
        symlink("original", &path)?;
        assert!(verify().is_err());
        fs::remove_file(&path)?;
        let file = fs::File::create(&path)?;
        assert!(verify().is_err());
        file.set_len(16 * 1024 * 1024 + 1)?;
        assert!(matches!(
            verify(),
            Err(AdminError::Invalid(
                "template evidence must be a bounded nonempty regular file"
            ))
        ));
        fs::rename(proof.path().join("original"), &path)?;
        verify()?;
    }
    let alias = proof.path().join("alias");
    symlink(".", &alias)?;
    assert!(TemplateApproval::verify(&input, &alias, proof.pin()).is_err());
    Ok(())
}

#[tokio::test]
#[ignore = "requires a disposable, migrated owner database"]
async fn expired_approval_during_audit_wait_rolls_back_the_entire_bootstrap() -> anyhow::Result<()>
{
    let (owner, _) = super::connections().await?;
    let input = spec();
    let mut proof = Evidence::issue(&input);
    let mut blocker = owner.pool.begin().await?;
    sqlx::query("LOCK TABLE audit_events IN SHARE MODE")
        .execute(&mut *blocker)
        .await?;
    let deadline: chrono::DateTime<Utc> =
        sqlx::query_scalar("SELECT clock_timestamp() + interval '1.5 seconds'")
            .fetch_one(&mut *blocker)
            .await?;
    proof.statement["expires_at"] = json!(deadline);
    proof.sign(&serde_json::to_vec(&proof.statement)?);
    let approved = TemplateApproval::verify(&input, &proof.path(), proof.pin())?;
    let mut other = input.clone();
    other.approved_template.version += 1;
    assert!(matches!(
        super::apply_bootstrap(&owner, &other, &approved, None, false).await,
        Err(AdminError::Invalid(
            "template approval does not match this tenant and version"
        ))
    ));
    let release = async {
        let mut waited = false;
        loop {
            let (blocked, expired): (bool,bool) = sqlx::query_as(
                "SELECT EXISTS(SELECT FROM pg_locks WHERE relation='audit_events'::regclass
                 AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))),clock_timestamp()>=$1")
                .bind(deadline).fetch_one(&mut *blocker).await?;
            waited |= blocked;
            if expired {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        blocker.commit().await?;
        anyhow::ensure!(waited, "bootstrap never reached the audit lock");
        Ok::<_, anyhow::Error>(())
    };
    let (attempt, released) = tokio::join!(
        super::apply_bootstrap(&owner, &input, &approved, None, false),
        release
    );
    released?;
    assert!(matches!(
        attempt,
        Err(AdminError::Invalid(
            "template approval is outside its validity window"
        ))
    ));
    let mut tx = super::tenant_tx(&owner, input.tenant.id).await?;
    let empty: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT FROM tenants WHERE id=$1)
        AND NOT EXISTS(SELECT FROM template_versions WHERE tenant_id=$1)
        AND NOT EXISTS(SELECT FROM audit_events WHERE tenant_id=$1)",
    )
    .bind(input.tenant.id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    assert!(empty);
    assert!(
        super::apply_signed(&owner, &input, None, false)
            .await?
            .changed
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires a disposable, migrated owner database"]
async fn signed_bootstrap_pins_template_and_records_only_evidence_digests() -> anyhow::Result<()> {
    let (owner, _) = super::connections().await?;
    let input = spec();
    let proof = Evidence::issue(&input);
    let validation = proof.cli(&input).arg("--validate-only").output()?;
    assert!(
        validation.status.success(),
        "signed template validation failed"
    );
    let receipt: Value = serde_json::from_slice(&validation.stdout)?;
    let expected = &receipt["template_approval"];
    assert_eq!(expected["signer_digest"], proof.pin);
    assert_eq!(
        expected["statement_digest"],
        digest(&fs::read(proof.path().join("approval.json"))?)
    );
    for field in ["sbom_digest", "scan_report_digest", "startup_report_digest"] {
        assert_eq!(expected[field], proof.statement[field]);
    }
    for changed in [true, false] {
        let result = proof
            .cli(&input)
            .arg("--apply")
            .env(
                "SANDBOX_ADMIN_DATABASE_URL",
                std::env::var("TEST_MIGRATION_DATABASE_URL")?,
            )
            .output()?;
        assert!(result.status.success(), "verified bootstrap failed");
        let body: Value = serde_json::from_slice(&result.stdout)?;
        assert_eq!(body["changed"], changed);
        assert_eq!(&body["template_approval"], expected);
        let mut tx = super::tenant_tx(&owner, input.tenant.id).await?;
        let audit:Value=sqlx::query_scalar("SELECT details FROM audit_events WHERE tenant_id=$1 AND action='platform:bootstrap' AND request_id=$2")
            .bind(input.tenant.id).bind(serde_json::from_value::<uuid::Uuid>(body["request_id"].clone())?).fetch_one(&mut *tx).await?;
        tx.commit().await?;
        assert_eq!(&audit["template_approval"], expected);
        for private in [
            "PRIVATE_REPORT_MARKER",
            "registry.example.test",
            "approval.sig",
        ] {
            assert!(!body.to_string().contains(private) && !audit.to_string().contains(private));
        }
    }
    Ok(())
}
