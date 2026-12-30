//! Human search metadata only. Never supplies Pod labels or runtime policy.
use crate::{
    db::{Actor, Database, load_instance},
    error::ApiError,
    policy_mutation::PolicyMutation,
};
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

const ACTION: &str = "instances:tag";
const REQUIRED: &[&str] = &["instances:read", ACTION];

#[derive(Debug, Deserialize, Serialize)]
pub struct TagSet {
    pub version: String,
    pub tags: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplaceTags {
    tags: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Receipt {
    pub tag_set: TagSet,
    tenant_id: Uuid,
    project_id: Uuid,
    instance_id: Uuid,
    idempotency_expires_at: DateTime<Utc>,
}

pub(crate) fn valid(tag: &str) -> bool {
    (1..=32).contains(&tag.len())
        && tag.as_bytes()[0].is_ascii_alphanumeric()
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(crate) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    id: Uuid,
) -> Result<TagSet, ApiError> {
    let (version, tags) = sqlx::query_as::<_, (i64, Vec<String>)>(
        "SELECT version,tags FROM instance_tags WHERE tenant_id=$1 AND instance_id=$2",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .unwrap_or((1, Vec::new()));
    Ok(TagSet {
        version: version.to_string(),
        tags,
    })
}

impl Database {
    pub(crate) async fn replace_tags(
        &self,
        actor: &Actor,
        id: Uuid,
        mut body: ReplaceTags,
        key: &str,
        expected: i64,
    ) -> Result<Receipt, ApiError> {
        if body.tags.len() > 16 || body.tags.iter().any(|tag| !valid(tag)) {
            return Err(ApiError::invalid(
                "Expected at most 16 tags matching [a-z0-9][a-z0-9_-]{0,31}",
            ));
        }
        body.tags.sort_unstable();
        if body.tags.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(ApiError::invalid("Duplicate tags"));
        }
        let tenant = actor.tenant_id;
        let mut tx = self.begin(tenant).await?;
        let project = load_instance(&mut tx, tenant, id, false).await?.project_id;
        Self::authorize_resource_actions(&mut tx, actor, project, REQUIRED).await?;
        let instance = load_instance(&mut tx, tenant, id, true).await?;
        Self::authorize_resource_actions(&mut tx, actor, project, REQUIRED).await?;
        let mutation = PolicyMutation::new(actor, project, ACTION, id, key, &body, expected)?;
        let result = if let Some(receipt) = mutation.replay(&mut tx).await? {
            receipt
        } else {
            let old = read(&mut tx, tenant, id).await?;
            if old.version != expected.to_string() {
                return Err(ApiError::new(
                    StatusCode::PRECONDITION_FAILED,
                    "VERSION_MISMATCH",
                    "Read the current tag set",
                ));
            }
            if instance.desired_state == "DELETED" {
                return Err(ApiError::conflict(
                    "INSTANCE_DELETED",
                    "Deleted instances cannot be tagged",
                ));
            }
            let version = expected
                .checked_add(1)
                .ok_or_else(|| ApiError::conflict("VERSION_EXHAUSTED", "Tag version exhausted"))?;
            sqlx::query(
                "INSERT INTO instance_tags(tenant_id,project_id,instance_id,version,tags)
                        VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id,instance_id)
                        DO UPDATE SET version=excluded.version,tags=excluded.tags",
            )
            .bind(tenant)
            .bind(project)
            .bind(id)
            .bind(version)
            .bind(&body.tags)
            .execute(&mut *tx)
            .await?;
            let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
                .fetch_one(&mut *tx)
                .await?;
            let receipt = Receipt {
                tenant_id: tenant,
                project_id: project,
                instance_id: id,
                tag_set: TagSet {
                    tags: body.tags,
                    version: version.to_string(),
                },
                idempotency_expires_at: now + Duration::days(7),
            };
            // Event readers need not have instance read access. Keep tag values private.
            let details = serde_json::json!({"tag_version":receipt.tag_set.version,"before_count":old.tags.len(),"after_count":receipt.tag_set.tags.len()});
            mutation
                .record(&mut tx, version, now, &details, &receipt)
                .await?;
            receipt
        };
        Self::authorize_resource_actions(&mut tx, actor, project, REQUIRED).await?;
        tx.commit().await?;
        Ok(result)
    }
}
