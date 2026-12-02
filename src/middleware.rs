//! The `password.confirm` middleware: Laravel's `RequirePassword`.

use laravel::http::middleware::Throttle;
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

/// Throttles the two-factor challenge when [`Limiters::two_factor`](crate::Limiters::two_factor)
/// names no limiter: five attempts a minute for each challenged user, as the `two-factor` limiter
/// in Fortify's published service provider does. Without it, anyone who knows a user's password
/// could guess their one-time codes as fast as the server answers.
///
/// A request without a challenged user is counted by its IP address.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThrottleTwoFactorChallenge;

impl ThrottleTwoFactorChallenge {
    /// The attempts each challenged user gets a minute.
    pub const PER_MINUTE: u32 = 5;
}

impl Middleware for ThrottleTwoFactorChallenge {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let challenged = request
            .session()
            .ok()
            .and_then(|session| session.get::<serde_json::Value>("login.id"));
        let key = match challenged {
            Some(id) => format!("login.id:{id}"),
            None => format!("ip:{}", request.ip()),
        };

        Throttle::per_minute(Self::PER_MINUTE)
            .bucket("fortify.two-factor")
            .by(key)
            .handle(request, next)
            .await
    }
}
