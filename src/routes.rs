//! Fortify's routes: `routes/routes.php`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use laravel::auth::{MustVerifyEmail, RedirectIfAuthenticated};
use laravel::http::middleware::Throttle;
use laravel::http::{Middleware, MiddlewareGroup, Next, Request, Response};
use laravel::mail::Address;
use laravel::routing::Router;
use laravel::time::ToSpan;

use crate::config::FortifyConfig;
use crate::features::Features;
use crate::http::{
    authenticated_session, confirmable_password, confirmed_password_status, confirmed_two_factor_authentication,
    new_password, password, password_reset_link, profile_information, recovery_code, registered_user,
    two_factor_authenticated_session, two_factor_authentication, two_factor_qr_code, two_factor_secret_key,
    verification,
};
use crate::middleware::RequirePassword;
use crate::state::LimiterUsing;
use crate::two_factor::TwoFactorAuthenticatable;

/// What route registration needs besides the configuration.
#[derive(Clone)]
pub(crate) struct RouteSetup {
    pub(crate) config: FortifyConfig,
    pub(crate) auth: MiddlewareGroup,
    pub(crate) limiters: HashMap<String, LimiterUsing>,
}

impl fmt::Debug for RouteSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteSetup").finish_non_exhaustive()
    }
}

impl RouteSetup {
    /// The throttle of a `fortify.limiters` entry: `"max,minutes"`, or a named limiter.
    pub(crate) fn throttle(&self, limiter: &str) -> laravel::Result<MiddlewareGroup> {
        if let Some((max, minutes)) = limiter.split_once(',')
            && let (Ok(max), Ok(minutes)) = (max.trim().parse::<u32>(), minutes.trim().parse::<i64>())
        {
            return Ok(MiddlewareGroup::new().with(Throttle::per(max, minutes.minutes())));
        }

        let using = self.limiters.get(limiter).cloned().ok_or_else(|| {
            crate::errors::fail(format!(
                "Rate limiter [{limiter}] is not defined: register it with `FortifyServiceProvider::limiter`"
            ))
        })?;

        Ok(MiddlewareGroup::new().with(NamedLimiter {
            name: limiter.to_owned(),
            using,
        }))
    }

    pub(crate) fn throttle_or_empty(&self, limiter: Option<&String>) -> MiddlewareGroup {
        limiter
            .and_then(|limiter| self.throttle(limiter).ok())
            .unwrap_or_default()
    }

    pub(crate) fn path(&self, custom: Option<&String>, default: &str) -> String {
        custom.cloned().unwrap_or_else(|| default.to_owned())
    }
}

/// A named rate limiter: `throttle:{name}` with `RateLimiter::for($name, ..)`. The limiter's name is
/// its bucket, as Laravel keys a named limiter's counts by its name.
#[derive(Clone)]
struct NamedLimiter {
    name: String,
    using: LimiterUsing,
}

impl Middleware for NamedLimiter {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        request.load_input().await?;

        let throttle = (self.using)(&request).bucket(self.name.clone());

        throttle.handle(request, next).await
    }
}

/// The two-factor challenge's throttle when `fortify.limiters.two-factor` names none: five attempts
/// a minute for the user being challenged, the `two-factor` limiter of Fortify's published service
/// provider. Without it, nothing would stop guessing codes once the password is known.
fn default_two_factor_throttle() -> MiddlewareGroup {
    let using: LimiterUsing = Arc::new(|request| {
        let id = request
            .session()
            .ok()
            .and_then(|session| session.get::<serde_json::Value>("login.id"))
            .map(|id| id.to_string())
            .unwrap_or_default();

        Throttle::per_minute(5).by(id)
    });

    MiddlewareGroup::new().with(NamedLimiter {
        name: "two-factor".to_owned(),
        using,
    })
}

/// Registers Fortify's routes in `route`, as `routes/routes.php` does.
pub(crate) fn register<U>(
    route: &mut Router,
    setup: &RouteSetup,
    verification_routes: Option<fn(&mut Router, &RouteSetup)>,
    passkey_routes: Option<fn(&mut Router, &RouteSetup)>,
) where
    U: TwoFactorAuthenticatable,
    for<'a> &'a U: Into<Address>,
{
    let config = &setup.config;
    let paths = &config.paths;
    let views = config.views;
    let auth = || setup.auth.clone();

    // Authentication...
    if views {
        route
            .get(
                &setup.path(paths.login.as_ref(), "/login"),
                authenticated_session::create,
            )
            .middleware(RedirectIfAuthenticated);
    }
    route
        .post(
            &setup.path(paths.login.as_ref(), "/login"),
            authenticated_session::store::<U>,
        )
        .middleware(RedirectIfAuthenticated)
        .middleware(setup.throttle_or_empty(config.limiters.login.as_ref()));
    route
        .post(
            &setup.path(paths.logout.as_ref(), "/logout"),
            authenticated_session::destroy::<U>,
        )
        .middleware(auth());

    // Password Reset...
    if Features::enabled_in(config, Features::RESET_PASSWORDS) {
        if views {
            route
                .get(
                    &setup.path(paths.password.request.as_ref(), "/forgot-password"),
                    password_reset_link::create,
                )
                .middleware(RedirectIfAuthenticated);
            route
                .get(
                    &setup.path(paths.password.reset.as_ref(), "/reset-password/{token}"),
                    new_password::create,
                )
                .middleware(RedirectIfAuthenticated);
        }
        route
            .post(
                &setup.path(paths.password.email.as_ref(), "/forgot-password"),
                password_reset_link::store::<U>,
            )
            .middleware(RedirectIfAuthenticated);
        route
            .post(
                &setup.path(paths.password.update.as_ref(), "/reset-password"),
                new_password::store::<U>,
            )
            .middleware(RedirectIfAuthenticated);
    }

    // Registration...
    if Features::enabled_in(config, Features::REGISTRATION) {
        if views {
            route
                .get(
                    &setup.path(paths.register.as_ref(), "/register"),
                    registered_user::create,
                )
                .middleware(RedirectIfAuthenticated);
        }
        route
            .post(
                &setup.path(paths.register.as_ref(), "/register"),
                registered_user::store::<U>,
            )
            .middleware(RedirectIfAuthenticated);
    }

    // Email Verification...
    if Features::enabled_in(config, Features::EMAIL_VERIFICATION)
        && let Some(verification_routes) = verification_routes
    {
        verification_routes(route, setup);
    }

    // Profile Information...
    if Features::enabled_in(config, Features::UPDATE_PROFILE_INFORMATION) {
        route
            .put(
                &setup.path(
                    paths.user_profile_information.update.as_ref(),
                    "/user/profile-information",
                ),
                profile_information::update::<U>,
            )
            .middleware(auth());
    }

    // Passwords...
    if Features::enabled_in(config, Features::UPDATE_PASSWORDS) {
        route
            .put(
                &setup.path(paths.user_password.update.as_ref(), "/user/password"),
                password::update::<U>,
            )
            .middleware(auth());
    }

    // Password Confirmation...
    if views {
        route
            .get(
                &setup.path(paths.password.confirm.as_ref(), "/user/confirm-password"),
                confirmable_password::show,
            )
            .middleware(auth());
    }
    route
        .get(
            &setup.path(paths.password.confirmation.as_ref(), "/user/confirmed-password-status"),
            confirmed_password_status::show,
        )
        .middleware(auth());
    route
        .post(
            &setup.path(paths.password.confirm.as_ref(), "/user/confirm-password"),
            confirmable_password::store::<U>,
        )
        .middleware(auth());

    // Two Factor Authentication...
    if Features::enabled_in(config, Features::TWO_FACTOR_AUTHENTICATION) {
        let two_factor = &paths.two_factor;
        if views {
            route
                .get(
                    &setup.path(two_factor.login.as_ref(), "/two-factor-challenge"),
                    two_factor_authenticated_session::create,
                )
                .middleware(RedirectIfAuthenticated);
        }
        route
            .post(
                &setup.path(two_factor.login.as_ref(), "/two-factor-challenge"),
                two_factor_authenticated_session::store::<U>,
            )
            .middleware(RedirectIfAuthenticated)
            .middleware(match &config.limiters.two_factor {
                Some(limiter) => setup.throttle_or_empty(Some(limiter)),
                None => default_two_factor_throttle(),
            });

        let middleware = if Features::option_enabled_in(config, Features::TWO_FACTOR_AUTHENTICATION, "confirmPassword")
        {
            auth().with(RequirePassword)
        } else {
            auth()
        };

        route
            .post(
                &setup.path(two_factor.enable.as_ref(), "/user/two-factor-authentication"),
                two_factor_authentication::store::<U>,
            )
            .middleware(middleware.clone());
        route
            .post(
                &setup.path(two_factor.confirm.as_ref(), "/user/confirmed-two-factor-authentication"),
                confirmed_two_factor_authentication::store::<U>,
            )
            .middleware(middleware.clone());
        route
            .delete(
                &setup.path(two_factor.disable.as_ref(), "/user/two-factor-authentication"),
                two_factor_authentication::destroy::<U>,
            )
            .middleware(middleware.clone());
        route
            .get(
                &setup.path(two_factor.qr_code.as_ref(), "/user/two-factor-qr-code"),
                two_factor_qr_code::show::<U>,
            )
            .middleware(middleware.clone());
        route
            .get(
                &setup.path(two_factor.secret_key.as_ref(), "/user/two-factor-secret-key"),
                two_factor_secret_key::show::<U>,
            )
            .middleware(middleware.clone());
        route
            .get(
                &setup.path(two_factor.recovery_codes.as_ref(), "/user/two-factor-recovery-codes"),
                recovery_code::index::<U>,
            )
            .middleware(middleware.clone());
        route
            .post(
                &setup.path(two_factor.recovery_codes.as_ref(), "/user/two-factor-recovery-codes"),
                recovery_code::store::<U>,
            )
            .middleware(middleware);
    }

    // Passkeys...
    if Features::enabled_in(config, Features::PASSKEYS)
        && let Some(passkey_routes) = passkey_routes
    {
        passkey_routes(route, setup);
    }
}

/// Registers the email verification routes, for a user type that derives `MustVerifyEmail`.
pub(crate) fn verification_routes<U>(route: &mut Router, setup: &RouteSetup)
where
    U: TwoFactorAuthenticatable + MustVerifyEmail,
    for<'a> &'a U: Into<Address>,
{
    let paths = &setup.config.paths.verification;
    let limiter = setup
        .config
        .limiters
        .verification
        .clone()
        .unwrap_or_else(|| "6,1".to_owned());
    let throttle = setup.throttle(&limiter).unwrap_or_default();

    if setup.config.views {
        route
            .get(
                &setup.path(paths.notice.as_ref(), "/email/verify"),
                verification::notice::<U>,
            )
            .middleware(setup.auth.clone());
    }
    route
        .get(
            &setup.path(paths.verify.as_ref(), "/email/verify/{id}/{hash}"),
            verification::verify::<U>,
        )
        .middleware(setup.auth.clone())
        .middleware(throttle.clone());
    route
        .post(
            &setup.path(paths.send.as_ref(), "/email/verification-notification"),
            verification::send::<U>,
        )
        .middleware(setup.auth.clone())
        .middleware(throttle);
}
