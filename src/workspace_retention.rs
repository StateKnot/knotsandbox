//! Workspace retention and destruction authority are independent of compute leases.
use crate::{
    db::{Actor, Database},
    error::ApiError,
    policy_mutation::PolicyMutation,
    workspaces::Workspace,
};
use axum::http::StatusCode;
use chrono::{DateTime, Duration, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

const MANAGE: &str = "workspaces:manage_retention";

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "action",
    rename_all = "SCREAMING_SNAKE_CASE",
    deny_unknown_fields
)]
pub(crate) enum RetentionChange {
    Extend {
        retention_until: DateTime<Utc>,
    },
    AuthorizeDelete {
        confirm_workspace_id: Uuid,
        authorization_expires_at: DateTime<Utc>,
    },
    RevokeDelete {},
}

async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    project: Uuid,
    change: &RetentionChange,
) -> Result<(), ApiError> {
    Database::authorize_resource(tx, actor, project, "workspaces:read").await?;
    Database::authorize(tx, actor, project, MANAGE).await?;
    if matches!(change, RetentionChange::AuthorizeDelete { .. }) {
        Database::authorize(tx, actor, project, "workspaces:delete").await?;
    }
    Ok(())
}

async fn delegate(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    workspace: &Workspace,
    version: i64,
    expiry: DateTime<Utc>,
) -> Result<Uuid, ApiError> {
    let identity = actor
        .authorization
        .as_ref()
        .ok_or_else(crate::request::unauthenticated)?;
    let id = Uuid::new_v4();
    let result = sqlx::query("INSERT INTO workspace_delete_delegations
          (id,tenant_id,project_id,workspace_id,version,cluster_epoch,attachment_generation,volume_handle,
           retention_until,expires_at,principal_id,identity_issuer,identity_subject,identity_client_id,
           principal_version,binding_generation,grant_versions)
        SELECT $1,w.tenant_id,w.project_id,w.id,$4,c.cluster_epoch,w.attachment_generation,w.csi_volume_id,
               w.retention_until,$5,$6,$7,$8,$9,r.authz_version,r.binding_generation,g.versions
          FROM workspaces w CROSS JOIN platform_configuration c
          CROSS JOIN sandbox_resolve_identity($7,$8,$9) r
          CROSS JOIN (SELECT sandbox_reclamation_grants($2,$10,$6,$5) AS versions) g
         WHERE w.tenant_id=$2 AND w.id=$3 AND c.singleton AND NOT c.safe_mode
           AND r.enabled AND r.principal_id=$6 AND g.versions IS NOT NULL")
        .bind(id).bind(workspace.tenant_id).bind(workspace.id).bind(version).bind(expiry)
        .bind(actor.principal_id).bind(&identity.issuer).bind(&identity.subject).bind(&identity.client_id)
        .bind(workspace.project_id).execute(&mut **tx).await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::forbidden());
    }
    Ok(id)
}

impl Database {
    pub(crate) async fn change_retention(
        &self,
        actor: &Actor,
        id: Uuid,
        change: RetentionChange,
        key: &str,
        expected: i64,
    ) -> Result<Workspace, ApiError> {
        let tenant = actor.tenant_id;
        let mut tx = self.begin(tenant).await?;
        let project =
            sqlx::query_scalar("SELECT project_id FROM workspaces WHERE tenant_id=$1 AND id=$2")
                .bind(tenant)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(ApiError::not_found)?;
        authorize(&mut tx, actor, project, &change).await?;
        let current: Workspace = sqlx::query_as(
            "SELECT * FROM workspaces WHERE tenant_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE",
        )
        .bind(tenant)
        .bind(project)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(ApiError::not_found)?;
        authorize(&mut tx, actor, project, &change).await?;
        let mutation = PolicyMutation::new(actor, project, MANAGE, id, key, &change, expected)?;
        if let Some(receipt) = mutation.replay(&mut tx).await? {
            authorize(&mut tx, actor, project, &change).await?;
            tx.commit().await?;
            return Ok(receipt);
        }
        if current.spec_version != expected {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "VERSION_MISMATCH",
                "Read the current workspace version",
            ));
        }
        if current.delete_requested_at.is_some()
            || matches!(current.status.as_str(), "DELETING" | "DELETED")
        {
            return Err(ApiError::conflict(
                "WORKSPACE_DELETION_ACCEPTED",
                "Retention cannot cancel accepted deletion",
            ));
        }
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&mut *tx)
            .await?;
        let version = expected.checked_add(1).ok_or_else(|| {
            ApiError::conflict("VERSION_EXHAUSTED", "Workspace version exhausted")
        })?;
        let (until, delegation, expiry) = match &change {
            RetentionChange::Extend { retention_until } => {
                let until = retention_until.trunc_subsecs(6);
                if until <= now || current.retention_until.is_some_and(|old| until <= old) {
                    return Err(ApiError::conflict(
                        "RETENTION_NOT_EXTENDED",
                        "Choose a later retention deadline in the future",
                    ));
                }
                (Some(until), None, None)
            }
            RetentionChange::AuthorizeDelete {
                confirm_workspace_id,
                authorization_expires_at,
            } => {
                let expiry = authorization_expires_at.trunc_subsecs(6);
                let until = current.retention_until
                    .filter(|at| *at > now && expiry > *at && expiry - *at <= Duration::hours(24))
                    .ok_or_else(|| ApiError::conflict(
                        "INVALID_RECLAMATION_WINDOW",
                        "Authorization must end within 24 hours after a future retention deadline",
                    ))?;
                let eligible: bool = sqlx::query_scalar(
                    "SELECT coalesce(csi_volume_id<>'',false) AND sandbox_workspace_writers_closed(tenant_id,id)
                     FROM workspaces WHERE tenant_id=$1 AND id=$2",
                )
                .bind(tenant)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                if *confirm_workspace_id != id
                    || current.status != "AVAILABLE"
                    || current.active_operation_id.is_some()
                    || !eligible
                {
                    return Err(ApiError::conflict(
                        "WORKSPACE_NOT_ELIGIBLE",
                        "Confirm the exact available workspace with closed writers and no holds",
                    ));
                }
                (
                    Some(until),
                    Some(delegate(&mut tx, actor, &current, version, expiry).await?),
                    Some(expiry),
                )
            }
            RetentionChange::RevokeDelete {} => {
                let exists: bool = sqlx::query_scalar(
                    "SELECT delete_authorization_ref IS NOT NULL FROM workspaces WHERE tenant_id=$1 AND id=$2",
                )
                .bind(tenant)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                if !exists {
                    return Err(ApiError::conflict(
                        "NO_DELETE_AUTHORIZATION",
                        "No automatic deletion to revoke",
                    ));
                }
                (current.retention_until, None, None)
            }
        };
        let updated: Workspace = sqlx::query_as(
            "UPDATE workspaces SET retention_until=$3, spec_version=$4, updated_at=$5,
                 delete_authorization_ref=$6::uuid::text WHERE tenant_id=$1 AND id=$2
             RETURNING *, $7::timestamptz AS automatic_delete_expires_at",
        )
        .bind(tenant)
        .bind(id)
        .bind(until)
        .bind(version)
        .bind(now)
        .bind(delegation)
        .bind(expiry)
        .fetch_one(&mut *tx)
        .await?;
        mutation
            .record(&mut tx, version, now, &change, &updated)
            .await?;
        authorize(&mut tx, actor, project, &change).await?;
        if !matches!(change, RetentionChange::RevokeDelete {}) {
            let valid: bool = sqlx::query_scalar(
                "SELECT clock_timestamp()<$4 AND ($3::uuid IS NULL OR
                   (sandbox_reclamation_authorized($1,$2,$3) AND sandbox_workspace_writers_closed($1,$2)))",
            )
            .bind(tenant)
            .bind(id)
            .bind(delegation)
            .bind(until)
            .fetch_one(&mut *tx)
            .await?;
            if !valid {
                return Err(ApiError::conflict(
                    "RECLAMATION_CHANGED",
                    "Retention or authorization changed before commit",
                ));
            }
        }
        tx.commit().await?;
        Ok(updated)
    }
}
