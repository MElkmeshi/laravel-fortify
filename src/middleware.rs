//! The `password.confirm` middleware: Laravel's `RequirePassword`.

use laravel::http::{IntoResponse, Json, Middleware, Next, Redirect, Request, Response, StatusCode};
use serde_json::json;

use crate::config;

/// Requires a recent password confirmation: Laravel's `password.confirm` middleware
/// (`Illuminate\Auth\Middleware\RequirePassword`), which Laravel Rust doesn't have.
///
/// When the session's `auth.password_confirmed_at` is older than
/// [`FortifyConfig::password_timeout`](crate::FortifyConfig::password_timeout), a JSON request gets
/// a `423` and a browser is redirected to Fortify's password confirmation view, which sends it back
/// afterwards.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequirePassword;

impl Middleware for RequirePassword {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let confirmed_at = request
            .session()?
            .get::<i64>("auth.password_confirmed_at")
            .unwrap_or_default();
        let elapsed = laravel::now().timestamp().as_second() - confirmed_at;
        let timeout = i64::try_from(config::current().password_timeout).unwrap_or(i64::MAX);

        if elapsed <= timeout {
            return Ok(next.run(request).await);
        }

        if request.wants_json() {
            return Ok((
                StatusCode::LOCKED,
                Json(json!({ "message": "Password confirmation required." })),
            )
                .into_response());
        }

        if request.method() == laravel::http::Method::GET {
            request.session()?.put("url.intended", request.full_url());
        }

        Ok(Redirect::to(laravel::url::route(crate::http::confirmable_password::show, ())?).into_response())
    }
}
