//! Authenticate and snapshot a candidate ticket before making Kubernetes
//! requests. No SQL transaction spans a network round trip. Redemption will
//! reacquire both locks and check the same launch, identity and grant versions.
use super::{Phase, ready, recheck};
use crate::{
    db::{Actor, Database, load_instance},
    error::ApiError,
    gateway_runtime::KnownRuntimeResources,
    runtime_manifest::RuntimeManifestContext,
};
use sqlx::Row;
use uuid::Uuid;

impl Database {
    pub(crate) async fn terminal_runtime(
        &self,
        actor: &Actor,
        id: Uuid,
        sid: Uuid,
        secret: &str,
        port: bool,
    ) -> Result<(RuntimeManifestContext, KnownRuntimeResources), ApiError> {
        let hash = super::ticket_digest(secret, port)?;
        let tenant = actor.tenant_id;
        let mut tx = self.begin(tenant).await?;
        let i = load_instance(&mut tx, tenant, id, false).await?;
        let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM terminal_sessions WHERE tenant_id=$1 AND instance_id=$2 AND id=$3
            AND ticket_hash=$4 AND principal_id=$5 AND dispatch_attempt_id IS NULL AND ticket_expires_at>clock_timestamp())")
            .bind(tenant).bind(id).bind(sid).bind(hash).bind(actor.principal_id).fetch_one(&mut *tx).await?;
        if !valid {
            return Err(ApiError::not_found());
        }
        recheck(&mut tx, actor, &i, sid, Phase::Ticket, port).await?;
        let identity = ready(&mut tx, &i).await?;
        let r=sqlx::query("SELECT i.namespace,w.storage_class,w.size_gib,t.image_ref,t.image_digest,
            t.status='APPROVED' AS template_approved,p.status='APPROVED' AS policy_approved,p.rules
            FROM instances i
            JOIN workspaces w ON (w.tenant_id,w.id)=(i.tenant_id,i.workspace_id)
            JOIN template_versions t ON (t.tenant_id,t.id)=(i.tenant_id,i.template_version_id)
            JOIN security_policy_versions p ON (p.tenant_id,p.id)=(i.tenant_id,i.security_policy_version_id)
            WHERE i.tenant_id=$1 AND i.id=$2 AND i.spec_version=$3 AND i.runtime_generation=$4 AND i.launch_id=$5")
            .bind(tenant).bind(id).bind(i.spec_version).bind(identity.runtime_generation).bind(identity.launch_id)
            .fetch_optional(&mut *tx).await?.ok_or_else(super::stale)?;
        let mut context = RuntimeManifestContext {
            tenant_id: tenant,
            project_id: i.project_id,
            instance_id: id,
            workspace_id: i.workspace_id,
            generation: identity.runtime_generation,
            launch_id: identity.launch_id,
            cluster_epoch: identity.cluster_epoch,
            namespace: r.try_get("namespace")?,
            storage_class: r.try_get("storage_class")?,
            workspace_snapshot: None,
            image_ref: r.try_get("image_ref")?,
            image_digest: r.try_get("image_digest")?,
            template_approved: r.try_get("template_approved")?,
            security_policy_approved: r.try_get("policy_approved")?,
            security_policy_rules: r.try_get("rules")?,
            cpu_millis: i.cpu_millis,
            memory_mib: i.memory_mib,
            workspace_size_gib: r.try_get("size_gib")?,
        };
        crate::workspace_restore::apply(&mut tx, &mut context).await?;
        let known =
            crate::gateway::known_resources(&mut tx, &context, Some(identity.pod_uid)).await?;
        tx.commit().await?;
        Ok((context, known))
    }
}
