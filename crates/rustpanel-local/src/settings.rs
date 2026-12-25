use crate::{
    auth::{self, Auth},
    http_error::ApiError,
    sites::SiteManager,
};
use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

const HISTORY_LIMIT: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Category {
    Account,
    Website,
    Migration,
    Server,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Preferences {
    website: bool,
    migration: bool,
    server: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            website: true,
            migration: true,
            server: true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Notification {
    pub id: Uuid,
    source: Option<Uuid>,
    pub category: Category,
    message: String,
    pub read: bool,
    at: DateTime<Utc>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inbox {
    pub preferences: Preferences,
    pub events: Vec<Notification>,
    pub helper_offline: bool,
}

impl Inbox {
    pub(crate) fn unchanged_since_install(&self) -> bool {
        self.preferences == Preferences::default() && self.events.is_empty() && !self.helper_offline
    }

    pub(crate) fn push(
        &mut self,
        category: Category,
        source: Option<Uuid>,
        message: String,
    ) -> bool {
        let enabled = match category {
            Category::Account => true,
            Category::Website => self.preferences.website,
            Category::Migration => self.preferences.migration,
            Category::Server => self.preferences.server,
        };
        if !enabled
            || source.is_some()
                && self
                    .events
                    .iter()
                    .any(|e| e.category == category && e.source == source && e.message == message)
        {
            return false;
        }
        self.events.insert(
            0,
            Notification {
                id: Uuid::new_v4(),
                source,
                category,
                message,
                read: false,
                at: Utc::now(),
            },
        );
        self.events.truncate(HISTORY_LIMIT);
        true
    }

    pub(crate) fn helper_status(&mut self, online: bool) -> bool {
        let offline = !online;
        if self.helper_offline == offline {
            return false;
        }
        self.helper_offline = offline;
        let message = if online {
            "Dịch vụ mpn-root đã kết nối lại."
        } else {
            "Panel mất kết nối với mpn-root. Các lệnh điều khiển website đang chờ."
        };
        self.push(Category::Server, None, message.into());
        true
    }
}

#[derive(Serialize)]
pub(crate) struct Settings {
    pub preferences: Preferences,
    pub notifications: Vec<Notification>,
    unread: usize,
}

impl From<&Inbox> for Settings {
    fn from(inbox: &Inbox) -> Self {
        Self {
            preferences: inbox.preferences.clone(),
            notifications: inbox.events.clone(),
            unread: inbox.events.iter().filter(|e| !e.read).count(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadSelection {
    ids: Vec<Uuid>,
}

async fn view(
    Extension(session): Extension<auth::Session>,
    State(sites): State<Arc<SiteManager>>,
) -> Result<Json<Settings>, ApiError> {
    if !session.is_admin() {
        return Ok(Json(Settings {
            preferences: Preferences::default(),
            notifications: Vec::new(),
            unread: 0,
        }));
    }
    Ok(Json(sites.settings()?))
}

async fn preferences(
    Extension(session): Extension<auth::Session>,
    State(sites): State<Arc<SiteManager>>,
    body: Result<Json<Preferences>, JsonRejection>,
) -> Result<Json<Settings>, ApiError> {
    session.require_admin()?;
    let Json(preferences) = body?;
    Ok(Json(sites.update_preferences(preferences)?))
}

async fn mark_read(
    Extension(session): Extension<auth::Session>,
    State(sites): State<Arc<SiteManager>>,
    body: Result<Json<ReadSelection>, JsonRejection>,
) -> Result<Json<Settings>, ApiError> {
    session.require_admin()?;
    let Json(choices) = body?;
    if choices.ids.len() > HISTORY_LIMIT {
        return Err(ApiError::new(
            axum::http::StatusCode::BAD_REQUEST,
            "Chỉ chọn tối đa 100 thông báo.",
        ));
    }
    Ok(Json(sites.mark_read(&choices.ids)?))
}

pub fn routes(auth: Arc<Auth>, sites: Arc<SiteManager>) -> Router {
    Router::new()
        .route(
            "/panel/api/settings/password",
            post(auth::password::change).layer(DefaultBodyLimit::max(24 * 1024)),
        )
        .with_state(auth)
        .layer(Extension(sites.clone()))
        .merge(
            Router::new()
                .route("/panel/api/settings", get(view))
                .route("/panel/api/settings/notifications", post(preferences))
                .route("/panel/api/settings/notifications/read", post(mark_read))
                .with_state(sites),
        )
}
