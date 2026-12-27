//! Project defaults supply a duration for future tasks. A project administrator
//! cannot delegate a stop on someone else's behalf through this endpoint.
use crate::{
    db::{Actor, Database},
    error::ApiError,
    policy_mutation::PolicyMutation,
};
use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(crate) async fn capture_creation_default(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    project: Uuid,
    instance: Uuid,
    profile: crate::model::WorkloadProfile,
) -> Result<(), ApiError> {
    // A single statement snapshot pairs the duration with its version. Only
    // the winning CREATE reaches this point; receipt replays never resample.
    let captured=sqlx::query(
        "INSERT INTO instance_idle_origins
        (tenant_id,project_id,instance_id,project_version,persistent_service,timeout_seconds)
        SELECT $1,$2,$3,coalesce(d.version,1),s.service,CASE WHEN NOT s.service THEN d.timeout_seconds END
        FROM (SELECT $4 OR coalesce(t.capabilities->>'workload_profile','TASK')<>'TASK' AS service
              FROM instances i JOIN template_versions t ON (t.tenant_id,t.id)=(i.tenant_id,i.template_version_id)
              WHERE i.tenant_id=$1 AND i.project_id=$2 AND i.id=$3) s
        LEFT JOIN project_idle_defaults d ON d.tenant_id=$1 AND d.project_id=$2",
    )
    .bind(tenant)
    .bind(project)
    .bind(instance)
    .bind(!profile.is_task())
    .execute(&mut **tx)
    .await?;
    if captured.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "IDLE_ORIGIN_UNAVAILABLE",
            "Cannot determine the instance workload profile",
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub(crate) enum ProjectIdleChange {
    Disabled {},
    StopAfterPlatformIdle { timeout_seconds: i64 },
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ProjectIdleDefault {
    project_id: Uuid,
    pub version: String,
    #[serde(flatten)]
    policy: ProjectIdleChange,
}

async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    project: Uuid,
) -> Result<(), ApiError> {
    Database::authorize_resource(tx, actor, project, "instances:read").await?;
    Database::authorize(tx, actor, project, "automations:write").await
}

impl Database {
    pub(crate) async fn project_idle_default(
        &self,
        actor: &Actor,
        project: Uuid,
    ) -> Result<ProjectIdleDefault, ApiError> {
        let mut tx = self.begin(actor.tenant_id).await?;
        Self::authorize_resource(&mut tx, actor, project, "instances:read").await?;
        let (version,timeout):(i64,Option<i64>)=sqlx::query_as(
            "SELECT version,timeout_seconds FROM project_idle_defaults WHERE tenant_id=$1 AND project_id=$2"
        ).bind(actor.tenant_id).bind(project).fetch_optional(&mut *tx).await?.unwrap_or((1,None));
        Self::authorize_resource(&mut tx, actor, project, "instances:read").await?;
        tx.commit().await?;
        Ok(ProjectIdleDefault {
            project_id: project,
            version: version.to_string(),
            policy: match timeout {
                Some(timeout_seconds) => {
                    ProjectIdleChange::StopAfterPlatformIdle { timeout_seconds }
                }
                None => ProjectIdleChange::Disabled {},
            },
        })
    }

    pub(crate) async fn change_project_idle_default(
        &self,
        actor: &Actor,
        project: Uuid,
        change: ProjectIdleChange,
        key: &str,
        expected: i64,
    ) -> Result<ProjectIdleDefault, ApiError> {
        let timeout = match change {
            ProjectIdleChange::Disabled {} => None,
            // An entire idle window must fit strictly inside a 24h delegation.
            ProjectIdleChange::StopAfterPlatformIdle { timeout_seconds }
                if (1..86400).contains(&timeout_seconds) =>
            {
                Some(timeout_seconds)
            }
            _ => {
                return Err(ApiError::invalid(
                    "timeout_seconds must be between 1 and 86399",
                ));
            }
        };
        let tenant = actor.tenant_id;
        let mut tx = self.begin(tenant).await?;
        authorize(&mut tx, actor, project).await?;
        let mutation = PolicyMutation::new(
            actor,
            project,
            "projects:idle_policy",
            project,
            key,
            &change,
            expected,
        )?;
        sqlx::query("INSERT INTO project_idle_defaults(tenant_id,project_id) VALUES($1,$2) ON CONFLICT DO NOTHING")
            .bind(tenant).bind(project).execute(&mut *tx).await?;
        let (current, max_ttl): (i64, i64) = sqlx::query_as(
            "SELECT d.version,p.max_ttl_seconds FROM project_idle_defaults d
            JOIN projects p ON (p.tenant_id,p.id)=(d.tenant_id,d.project_id)
            WHERE d.tenant_id=$1 AND d.project_id=$2 FOR UPDATE OF d",
        )
        .bind(tenant)
        .bind(project)
        .fetch_one(&mut *tx)
        .await?;
        authorize(&mut tx, actor, project).await?;
        if let Some(receipt) = mutation.replay(&mut tx).await? {
            authorize(&mut tx, actor, project).await?;
            tx.commit().await?;
            return Ok(receipt);
        }
        if current != expected {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "VERSION_MISMATCH",
                "Read the current project idle policy",
            ));
        }
        if timeout.is_some_and(|n| n >= max_ttl) {
            return Err(ApiError::invalid(
                "Idle timeout must be shorter than the project maximum TTL",
            ));
        }
        let version = current.checked_add(1).ok_or_else(|| {
            ApiError::conflict("VERSION_EXHAUSTED", "Project idle policy version exhausted")
        })?;
        let now:DateTime<Utc>=sqlx::query_scalar("UPDATE project_idle_defaults SET version=$3,timeout_seconds=$4 WHERE tenant_id=$1 AND project_id=$2 RETURNING clock_timestamp()")
            .bind(tenant).bind(project).bind(version).bind(timeout).fetch_one(&mut *tx).await?;
        let result = ProjectIdleDefault {
            project_id: project,
            version: version.to_string(),
            policy: change,
        };
        mutation
            .record(&mut tx, version, now, &result, &result)
            .await?;
        authorize(&mut tx, actor, project).await?;
        tx.commit().await?;
        Ok(result)
    }
}
