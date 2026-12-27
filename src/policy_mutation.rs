use crate::{db::Actor, error::ApiError, request::request_digest};
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

/// Policy endpoints serialize on their own resource before looking up
/// receipts. Only public policy state goes into events, never identity bindings.
pub(crate) struct PolicyMutation<'a> {
    actor: &'a Actor,
    project: Uuid,
    action: &'static str,
    target: Uuid,
    hash: String,
    digest: Vec<u8>,
}

impl<'a> PolicyMutation<'a> {
    pub(crate) fn new(
        actor: &'a Actor,
        project: Uuid,
        action: &'static str,
        target: Uuid,
        key: &str,
        change: &impl Serialize,
        expected: i64,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            actor,
            project,
            action,
            target,
            hash: format!("{:x}", Sha256::digest(key.as_bytes())),
            digest: request_digest(change, Some(expected))?,
        })
    }
    pub(crate) async fn replay<T: serde::de::DeserializeOwned>(
        &self,
        tx: &mut Transaction<'_, Postgres>,
    ) -> Result<Option<T>, ApiError> {
        let row=sqlx::query("SELECT request_hash,response_body,expires_at>clock_timestamp() AS fresh
            FROM management_receipts WHERE tenant_id=$1 AND principal_id=$2 AND action=$3 AND target_id=$4 AND key_hash=$5")
            .bind(self.actor.tenant_id).bind(self.actor.principal_id).bind(self.action).bind(self.target).bind(&self.hash).fetch_optional(&mut **tx).await?;
        let Some(row) = row else { return Ok(None) };
        if row.try_get::<Vec<u8>, _>("request_hash")? != self.digest {
            return Err(ApiError::conflict(
                "IDEMPOTENCY_CONFLICT",
                "Key already used with different policy parameters",
            ));
        }
        if !row.try_get::<bool, _>("fresh")? {
            return Err(ApiError::new(
                StatusCode::GONE,
                "IDEMPOTENCY_EXPIRED",
                "Read the current policy before reconciling this request",
            ));
        }
        serde_json::from_value(row.try_get("response_body")?)
            .map(Some)
            .map_err(|_| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INVALID_RECEIPT",
                    "Invalid policy receipt",
                )
            })
    }

    pub(crate) async fn record(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        version: i64,
        now: DateTime<Utc>,
        details: &(impl Serialize + Sync),
        receipt: &(impl Serialize + Sync),
    ) -> Result<(), ApiError> {
        let actor = self.actor;
        let tenant = actor.tenant_id;
        let expires = now + Duration::days(7);
        sqlx::query("INSERT INTO audit_events(tenant_id,project_id,actor_principal_id,request_id,resource_id,action,outcome,details)
                     VALUES($1,$2,$3,$4,$5,$6,'SUCCEEDED',$7)")
            .bind(tenant).bind(self.project).bind(actor.principal_id).bind(actor.request_id).bind(self.target).bind(self.action).bind(sqlx::types::Json(details)).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO domain_events(tenant_id,project_id,aggregate_id,aggregate_version,event_type,request_id,payload)
                     VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind(tenant).bind(self.project).bind(self.target).bind(version).bind(format!("{}.succeeded",self.action)).bind(actor.request_id).bind(sqlx::types::Json(details)).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO management_receipts(tenant_id,project_id,principal_id,action,target_id,key_hash,request_hash,resource_id,response_status,response_body,created_at,expires_at,tombstone_until)
                     VALUES($1,$2,$3,$4,$5,$6,$7,$5,200,$8,$9,$10,$11)")
            .bind(tenant).bind(self.project).bind(actor.principal_id).bind(self.action).bind(self.target).bind(&self.hash).bind(&self.digest).bind(sqlx::types::Json(receipt))
            .bind(now).bind(expires).bind(expires+Duration::days(90)).execute(&mut **tx).await?;
        Ok(())
    }
}
