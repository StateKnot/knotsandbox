//! Each download is a bounded, single-statement read. The next range starts at
//! the first excluded row, including its UUID for equal timestamps.
use std::sync::Arc;

use axum::{
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{AppState, actor};
use crate::{
    db::{Actor, Database},
    error::ApiError,
    history::{AuditRecord, HistoryRow, PROJECT_AUDIT_SELECT},
    tenant_audit::{self, TENANT_AUDIT_SELECT, TenantAuditRecord},
};

const BATCH: usize = 100;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportQuery {
    project_id: Option<Uuid>,
    from: String,
    from_id: Option<Uuid>,
    until: String,
}

#[derive(Serialize)]
struct Boundary {
    from: DateTime<Utc>,
    from_id: Uuid,
}

#[derive(Serialize)]
struct Segment<T> {
    format: &'static str,
    tenant_id: Uuid,
    project_id: Option<Uuid>,
    from: DateTime<Utc>,
    from_id: Option<Uuid>,
    until: DateTime<Utc>,
    record_count: usize,
    items: Vec<T>,
    next: Option<Boundary>,
}

fn timestamp(raw: &str) -> Result<DateTime<Utc>, ApiError> {
    let invalid =
        || ApiError::invalid("Use RFC 3339 timestamps with at most six fractional digits");
    // Reject excess digits before chrono can truncate them at nanosecond precision.
    if raw
        .split_once('.')
        .is_some_and(|(_, tail)| tail.bytes().take_while(u8::is_ascii_digit).count() > 6)
    {
        return Err(invalid());
    }
    let parsed = DateTime::parse_from_rfc3339(raw)
        .map_err(|_| invalid())?
        .to_utc();
    if parsed.timestamp_subsec_nanos() >= 1_000_000_000 {
        return Err(invalid());
    }
    Ok(parsed)
}

pub(super) async fn project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    query: Result<Query<ExportQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(q) = query.map_err(|_| ApiError::invalid("Invalid project audit export query"))?;
    if q.project_id.is_none() {
        return Err(ApiError::invalid("Project audit requires project_id"));
    }
    export(&state, actor(&state, &headers).await?, q).await
}

pub(super) async fn tenant(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    query: Result<Query<ExportQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(q) = query.map_err(|_| ApiError::invalid("Invalid tenant audit export query"))?;
    if q.project_id.is_some() {
        return Err(ApiError::invalid("Tenant audit excludes project_id"));
    }
    export(&state, actor(&state, &headers).await?, q).await
}

async fn authorize(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &Actor,
    project: Option<Uuid>,
) -> Result<(), ApiError> {
    match project {
        Some(id) => Database::authorize_resource(tx, actor, id, "audit:read").await,
        None => tenant_audit::authorize(tx, actor).await,
    }
}

async fn export(state: &AppState, actor: Actor, q: ExportQuery) -> Result<Response, ApiError> {
    let mut tx = state.database.begin(actor.tenant_id).await?;
    authorize(&mut tx, &actor, q.project_id).await?;
    let from = timestamp(&q.from)?;
    let until = timestamp(&q.until)?;
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    if from >= until || until > now || until - from > Duration::days(1) {
        return Err(ApiError::invalid(
            "Audit export requires a past interval of at most 24 hours",
        ));
    }
    let first = q.from_id.unwrap_or_default();
    let bytes = match q.project_id {
        Some(project) => {
            let sql = format!(
                "{PROJECT_AUDIT_SELECT}
                AND (a.occurred_at,a.id)>=($3,$4) AND a.occurred_at<$5
                ORDER BY a.occurred_at,a.id LIMIT $6"
            );
            let rows = sqlx::query_as::<_, AuditRecord>(&sql)
                .bind(actor.tenant_id)
                .bind(project)
                .bind(from)
                .bind(first)
                .bind(until)
                .bind((BATCH + 1) as i64)
                .fetch_all(&mut *tx)
                .await?;
            encode(actor.tenant_id, &q, from, until, rows)?
        }
        None => {
            let sql = format!(
                "{TENANT_AUDIT_SELECT}
                AND (a.occurred_at,a.id)>=($2,$3) AND a.occurred_at<$4
                ORDER BY a.occurred_at,a.id LIMIT $5"
            );
            let rows = sqlx::query_as::<_, TenantAuditRecord>(&sql)
                .bind(actor.tenant_id)
                .bind(from)
                .bind(first)
                .bind(until)
                .bind((BATCH + 1) as i64)
                .fetch_all(&mut *tx)
                .await?;
            encode(actor.tenant_id, &q, from, until, rows)?
        }
    };
    let digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(&bytes)));
    // A fresh statement after all I/O and serialization catches withdrawals
    // during lock waits, including when the requested interval is empty.
    authorize(&mut tx, &actor, q.project_id).await?;
    tx.commit().await?;
    let disposition = match q.project_id {
        Some(_) => "attachment; filename=\"project-audit.json\"",
        None => "attachment; filename=\"tenant-audit.json\"",
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        [("content-digest", digest)],
        bytes,
    )
        .into_response())
}

fn encode<T: Serialize + HistoryRow>(
    tenant_id: Uuid,
    q: &ExportQuery,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
    mut items: Vec<T>,
) -> Result<Vec<u8>, ApiError> {
    let next = if items.len() > BATCH {
        items.pop().map(|row| Boundary {
            from: row.time(),
            from_id: row.id(),
        })
    } else {
        None
    };
    let segment = Segment {
        format: "knotsandbox.audit.v1",
        tenant_id,
        project_id: q.project_id,
        from,
        from_id: q.from_id,
        until,
        record_count: items.len(),
        items,
        next,
    };
    serde_json::to_vec(&segment).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "Failed to serialize audit segment",
        )
    })
}
