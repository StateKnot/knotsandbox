//! Only fields needed to select immutable inputs for POST /v1/instances.
use axum::{
    Json,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, Postgres, Transaction, postgres::PgRow};
use std::sync::Arc;
use uuid::Uuid;

use super::{AppState, actor};
use crate::{
    db::{Actor, Database},
    error::ApiError,
    history::{HistoryPage, HistoryQuery, HistoryRow, Window},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CatalogQuery {
    project_id: Uuid,
    limit: Option<i64>,
    cursor: Option<String>,
    name: Option<String>,
    version: Option<String>,
}

impl CatalogQuery {
    fn selection(&self) -> Result<Option<(&str, i64)>, ApiError> {
        match (&self.name, &self.version) {
            (None, None) => Ok(None),
            (Some(name), Some(version))
                if self.limit.is_none()
                    && self.cursor.is_none()
                    && !name.trim().is_empty()
                    && name.chars().count() <= 128
                    && !name.chars().any(char::is_control) =>
            {
                let number = version
                    .parse::<i64>()
                    .ok()
                    .filter(|v| *v > 0 && v.to_string() == *version)
                    .ok_or_else(|| ApiError::invalid("version must be a positive decimal int64"))?;
                Ok(Some((name, number)))
            }
            _ => Err(ApiError::invalid(
                "Provide name and version together without pagination",
            )),
        }
    }
}

#[derive(Serialize)]
struct Page<T> {
    tenant_id: Uuid,
    project_id: Uuid,
    #[serde(flatten)]
    page: HistoryPage<T>,
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct Template {
    template_version_id: Uuid,
    name: String,
    version: String,
    image_digest: String,
    runner_version: String,
    workload_profile: String,
    created_at: DateTime<Utc>,
}
impl HistoryRow for Template {
    fn id(&self) -> Uuid {
        self.template_version_id
    }
    fn time(&self) -> DateTime<Utc> {
        self.created_at
    }
}

pub(super) trait CatalogEntry:
    Serialize + HistoryRow + Send + Unpin + for<'r> FromRow<'r, PgRow>
{
    const KIND: &'static str;
    const SELECT: &'static str;
}

impl CatalogEntry for Template {
    const KIND: &'static str = "templates";
    // Use the same conservative service classification as idle_defaults.
    const SELECT: &'static str = "SELECT id AS template_version_id, name, version::text,
        image_digest, runner_version, created_at,
        CASE WHEN coalesce(capabilities->>'workload_profile','TASK')='TASK' THEN 'TASK'
             ELSE 'PERSISTENT_SERVICE' END AS workload_profile
        FROM template_versions";
}

#[derive(Serialize, sqlx::FromRow)]
pub(super) struct SecurityProfile {
    security_profile_id: Uuid,
    name: String,
    version: String,
    created_at: DateTime<Utc>,
}

impl HistoryRow for SecurityProfile {
    fn id(&self) -> Uuid {
        self.security_profile_id
    }
    fn time(&self) -> DateTime<Utc> {
        self.created_at
    }
}

impl CatalogEntry for SecurityProfile {
    const KIND: &'static str = "security-profiles";
    const SELECT: &'static str = "SELECT id AS security_profile_id, name, version::text,
        created_at FROM security_policy_versions";
}

async fn authorize(
    tx: &mut Transaction<'_, Postgres>,
    actor: &Actor,
    project: Uuid,
) -> Result<(), ApiError> {
    Database::authorize_http(
        tx,
        actor,
        project,
        &["capabilities:read", "instances:create"],
    )
    .await
    .map_err(|e| {
        if e.status == StatusCode::FORBIDDEN {
            ApiError::not_found()
        } else {
            e
        }
    })
}

pub(super) async fn list<T: CatalogEntry>(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    query: Result<Query<CatalogQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(q) = query.map_err(|_| ApiError::invalid("Invalid catalog query"))?;
    let selection = q.selection()?;
    let query = HistoryQuery {
        project_id: q.project_id,
        instance_id: None,
        limit: q.limit,
        cursor: q.cursor.clone(),
    };
    let actor = actor(&state, &headers).await?;
    let mut tx = state.database.begin(actor.tenant_id).await?;
    authorize(&mut tx, &actor, q.project_id).await?;
    let now = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await?;
    let signer = &state.cursor_signer;
    let window = Window::new(&query, &actor, T::KIND, signer, now)?;
    let approved = format!(
        "{} WHERE tenant_id=$1 AND status='APPROVED' AND created_at<=$2",
        T::SELECT
    );
    let rows = if let Some((name, version)) = selection {
        // Both catalogs have UNIQUE(tenant_id,name,version). An exact request
        // never falls back to the latest approval or scans client-side pages.
        sqlx::query_as::<_, T>(&format!("{approved} AND name=$3 AND version=$4"))
            .bind(actor.tenant_id)
            .bind(window.cutoff)
            .bind(name)
            .bind(version)
            .fetch_all(&mut *tx)
            .await?
    } else {
        let statement = format!(
            "{approved} AND ($3::timestamptz IS NULL OR (created_at,id)<($3,$4))
            ORDER BY created_at DESC,id DESC LIMIT $5"
        );
        sqlx::query_as::<_, T>(&statement)
            .bind(actor.tenant_id)
            .bind(window.cutoff)
            .bind(window.after_time)
            .bind(window.after_id)
            .bind(window.limit + 1)
            .fetch_all(&mut *tx)
            .await?
    };
    let page = window.page(rows, &query, &actor, T::KIND, signer)?;
    let response = Json(Page {
        tenant_id: actor.tenant_id,
        project_id: q.project_id,
        page,
    })
    .into_response();
    authorize(&mut tx, &actor, q.project_id).await?;
    tx.commit().await?;
    Ok(response)
}
