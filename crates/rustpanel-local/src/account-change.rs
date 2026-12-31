use super::*;
use crate::{
    credentials::{rotate, valid_password, Rotation},
    sites::SiteManager,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePassword {
    current_password: String,
    new_password: String,
    confirmation: String,
}

pub async fn change(
    State(auth): State<Arc<Auth>>,
    Extension(session): Extension<Session>,
    Extension(sites): Extension<Arc<SiteManager>>,
    headers: HeaderMap,
    body: Result<Json<ChangePassword>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(input) = body?;
    let current = Zeroizing::new(input.current_password);
    let new = Zeroizing::new(input.new_password);
    let confirmation = Zeroizing::new(input.confirmation);
    if !valid_password(new.as_bytes()) || new == current {
        return Err(ApiError::new(StatusCode::BAD_REQUEST,
            "Chọn mật khẩu mới dài 12–1024 byte, khác mật khẩu hiện tại và không có ký tự xuống dòng."));
    }
    if new != confirmation {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Hai mật khẩu mới khác nhau.",
        ));
    }
    if current.len() > MAX_PASSWORD {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Mật khẩu hiện tại không đúng.",
        ));
    }
    let permit = auth.verifying.clone().try_acquire_owned().map_err(|_| {
        ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "Đang xác minh tài khoản. Vui lòng thử lại.",
        )
    })?;
    let peer = single_header(&headers, "x-real-ip").and_then(|value| value.parse().ok());
    auth.register_attempt(Instant::now(), peer)?;
    let path = auth.account_path.clone();
    let users_dir = auth.users_dir();
    let is_super = session.is_super_admin;
    let username = session.username().to_string();
    let revision = session.revision;
    let sites_bg = sites.clone();
    // Finish the durable change and notification even if the HTTP client disconnects.
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let outcome = if is_super {
            let outcome = rotate(&path, revision, current.as_bytes(), new.as_bytes())?;
            if matches!(outcome, Rotation::Changed) && sites_bg.record_password_change().is_err() {
                eprintln!("rustpanel-local: không ghi được thông báo đổi mật khẩu");
            }
            outcome
        } else {
            let dir = users_dir.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "users store missing")
            })?;
            users::rotate_sub_user_password(
                &dir,
                &username,
                revision,
                current.as_bytes(),
                new.as_bytes(),
            )?
        };
        Ok::<_, std::io::Error>(outcome)
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|_| ApiError::internal())?;
    match outcome {
        Rotation::WrongPassword => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Mật khẩu hiện tại không đúng.",
        )),
        Rotation::Stale => Err(ApiError::unauthorized()),
        Rotation::Changed => {
            crate::audit::record(
                sites.state_dir(),
                session.username(),
                crate::audit::role_str(session.access.role),
                "password_change",
                session.username(),
                &crate::audit::client_ip(&headers),
                true,
                "Đổi mật khẩu thành công",
            );
            if is_super {
                auth.state
                    .lock()
                    .map_err(|_| ApiError::internal())?
                    .sessions
                    .retain(|_, s| !s.is_super_admin || s.revision != revision);
            } else {
                auth.revoke_user(session.username());
            }
            Ok((
                StatusCode::NO_CONTENT,
                [(header::SET_COOKIE, session_cookie("", 0)?)],
            )
                .into_response())
        }
    }
}
