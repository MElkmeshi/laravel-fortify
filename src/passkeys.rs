//! Passkeys: Fortify 1.44's integration of `laravel/passkeys` (here `laravel-passkey`). Fortify
//! registers the passkey routes under its own paths, middleware and limiter, and configures the
//! passkeys package from `fortify.passkeys`, as `FortifyServiceProvider::configurePasskeys()` does.

use std::fmt;
use std::sync::Arc;

use laravel::auth::RedirectIfAuthenticated;
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::routing::Router;
use laravel_passkey::{PasskeyAuthenticatable, PasskeysServiceProvider, http};

use crate::config::FortifyConfig;
use crate::features::Features;
use crate::middleware::RequirePassword;
use crate::routes::RouteSetup;

type ConfigHook = Arc<dyn Fn(&mut Config, &Env) + Send + Sync>;
type RegisterHook = Arc<dyn Fn(&mut Registrar) + Send + Sync>;

/// What `FortifyServiceProvider::passkeys` set up for the user type.
#[derive(Clone)]
pub(crate) struct PasskeySetup {
    pub(crate) config: ConfigHook,
    pub(crate) register: RegisterHook,
    pub(crate) routes: fn(&mut Router, &RouteSetup),
}

impl fmt::Debug for PasskeySetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeySetup").finish_non_exhaustive()
    }
}

impl PasskeySetup {
    pub(crate) fn new<U: PasskeyAuthenticatable>(provider: PasskeysServiceProvider<U>) -> Self {
        let provider = Arc::new(provider.ignore_routes());
        let configures = Arc::clone(&provider);
        Self {
            config: Arc::new(move |config, env| {
                configures.config(config, env);
                configure(config);
            }),
            register: Arc::new(move |app| provider.register(app)),
            routes: routes::<U>,
        }
    }
}

/// `configurePasskeys()`: the passkeys settings from Fortify's.
fn configure(config: &mut Config) {
    let fortify = config.section::<FortifyConfig>().clone();
    let passkeys = config.section_mut::<laravel_passkey::PasskeysConfig>();
    passkeys.relying_party_id = fortify.passkeys.relying_party_id.clone();
    passkeys.allowed_origins = fortify.passkeys.allowed_origins.clone();
    passkeys.user_handle_secret = fortify.passkeys.user_handle_secret.clone();
    passkeys.timeout = fortify.passkeys.timeout;
    passkeys.guard = fortify.guard.clone();
    passkeys.redirect = fortify.redirects.login.clone().unwrap_or_else(|| fortify.home.clone());
    passkeys.throttle = fortify
        .limiters
        .passkeys
        .as_ref()
        .map(|limiter| format!("throttle:{limiter}"));
}

/// Whether the passkeys package still holds what Fortify copied into it: `with_config` changes to
/// `fortify.passkeys` come after the copy.
pub(crate) fn in_sync(config: &Config) -> bool {
    let fortify = config.section::<FortifyConfig>();
    let passkeys = config.section::<laravel_passkey::PasskeysConfig>();
    passkeys.relying_party_id == fortify.passkeys.relying_party_id
        && passkeys.allowed_origins == fortify.passkeys.allowed_origins
        && passkeys.user_handle_secret == fortify.passkeys.user_handle_secret
        && passkeys.timeout == fortify.passkeys.timeout
}

/// The passkey routes of `routes/routes.php`.
fn routes<U: PasskeyAuthenticatable>(route: &mut Router, setup: &RouteSetup) {
    let config = &setup.config;
    let paths = &config.paths.passkey;
    let throttle = setup.throttle_or_empty(config.limiters.passkeys.as_ref());
    let auth = setup.auth.clone();
    let manage = if Features::passkeys_confirm_password(config) {
        auth.clone().with(RequirePassword)
    } else {
        auth.clone()
    };

    route
        .get(
            &setup.path(paths.login_options.as_ref(), "/passkeys/login/options"),
            http::login_options::<U>,
        )
        .middleware(RedirectIfAuthenticated)
        .middleware(throttle.clone());
    route
        .post(&setup.path(paths.login.as_ref(), "/passkeys/login"), http::login::<U>)
        .middleware(RedirectIfAuthenticated)
        .middleware(throttle.clone());
    route
        .get(
            &setup.path(paths.confirm_options.as_ref(), "/passkeys/confirm/options"),
            http::confirm_options::<U>,
        )
        .middleware(auth.clone())
        .middleware(throttle.clone());
    route
        .post(
            &setup.path(paths.confirm.as_ref(), "/passkeys/confirm"),
            http::confirm::<U>,
        )
        .middleware(auth)
        .middleware(throttle.clone());
    route
        .get(
            &setup.path(paths.registration_options.as_ref(), "/user/passkeys/options"),
            http::registration_options::<U>,
        )
        .middleware(manage.clone())
        .middleware(throttle.clone());
    route
        .post(&setup.path(paths.store.as_ref(), "/user/passkeys"), http::store::<U>)
        .middleware(manage.clone())
        .middleware(throttle);
    route
        .delete(
            &setup.path(paths.destroy.as_ref(), "/user/passkeys/{passkey}"),
            http::destroy::<U>,
        )
        .middleware(manage);
}
