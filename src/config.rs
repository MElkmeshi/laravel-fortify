//! Fortify's configuration section: `config/fortify.php`.

use laravel::config::{Env, Section};

use crate::features::Feature;

/// Fortify's settings, with the defaults of the package's `config/fortify.php`.
///
/// Change any field in your application's `with_config` callback, as you would edit the published
/// `config/fortify.php`:
///
/// ```ignore
/// use laravel_fortify::{Feature, FortifyConfig, TwoFactorOptions};
///
/// Application::configure()
///     .with_config(|config, _| {
///         let fortify = config.section_mut::<FortifyConfig>();
///         fortify.home = "/dashboard".to_owned();
///         fortify.lowercase_usernames = true;
///         fortify.features = vec![
///             Feature::Registration,
///             Feature::ResetPasswords,
///             Feature::TwoFactorAuthentication(TwoFactorOptions::new().confirm(true).confirm_password(true)),
///         ];
///     })
/// ```
#[derive(Debug, Clone, Section)]
pub struct FortifyConfig {
    /// The authentication guard Fortify uses while authenticating users: `fortify.guard`.
    ///
    /// Laravel Rust applications have a single session guard, which these settings call `web`, so
    /// `web` is the only value the provider accepts at boot.
    #[section(default = "web")]
    pub guard: String,

    /// The password broker Fortify uses when users reset their passwords: `fortify.passwords`.
    ///
    /// Laravel Rust has a single password broker, which these settings call `users`, so `users`
    /// is the only value the provider accepts at boot.
    #[section(default = "users")]
    pub passwords: String,

    /// The request field that holds the username when users log in: `fortify.username`. It must
    /// name the field your user model logs in by (its `#[auth(username)]` field, or `email`).
    #[section(default = "email")]
    pub username: String,

    /// The request field that holds the email address for password resets: `fortify.email`.
    #[section(default = "email")]
    pub email: String,

    /// Lowercase usernames before they're saved and before users log in with them:
    /// `fortify.lowercase_usernames`.
    pub lowercase_usernames: bool,

    /// Where users go after they log in, when no other redirect is configured: `fortify.home`.
    #[section(default = "/home")]
    pub home: String,

    /// The URI prefix of every Fortify route: `fortify.prefix`.
    #[section(default = "")]
    pub prefix: String,

    /// The domain of every Fortify route, if any: `fortify.domain`.
    pub domain: Option<String>,

    /// The rate limiters of the login, two-factor, passkey, and verification routes:
    /// `fortify.limiters`.
    pub limiters: Limiters,

    /// Custom paths of Fortify's routes: `fortify.paths`.
    pub paths: Paths,

    /// Custom redirects after Fortify's actions: `fortify.redirects`.
    pub redirects: Redirects,

    /// Whether Fortify registers the routes that return views, such as `GET /login`:
    /// `fortify.views`. Turn it off for a single-page application.
    #[section(default = true)]
    pub views: bool,

    /// The passkey settings: `fortify.passkeys`. They configure the `laravel/passkeys` package,
    /// which this crate doesn't include yet, so nothing reads them.
    #[env(with = passkeys_from_env)]
    pub passkeys: PasskeysConfig,

    /// The features Fortify enables: `fortify.features`. The default enables every feature, as
    /// the package's own `config/fortify.php` does.
    #[section(default = Feature::defaults())]
    pub features: Vec<Feature>,

    /// The number of seconds a password confirmation lasts: Laravel's `auth.password_timeout`,
    /// which Fortify's password confirmation status route and the `password.confirm` middleware
    /// read.
    #[env("AUTH_PASSWORD_TIMEOUT", default = 10800)]
    pub password_timeout: u64,
}

/// The rate limiters of Fortify's routes: `fortify.limiters`.
///
/// Each value names a limiter registered with
/// [`FortifyServiceProvider::limiter`](crate::FortifyServiceProvider::limiter), or gives the limit
/// as `"max,minutes"`, as Laravel's `throttle:6,1` middleware does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limiters {
    /// The login route's limiter: `fortify.limiters.login`. Without one, the login pipeline
    /// throttles failed attempts itself with [`LoginRateLimiter`](crate::LoginRateLimiter).
    pub login: Option<String>,
    /// The two-factor challenge route's limiter: `fortify.limiters.two-factor`. Without one, the
    /// challenge allows five attempts a minute for each challenged user, with
    /// [`ThrottleTwoFactorChallenge`](crate::ThrottleTwoFactorChallenge).
    pub two_factor: Option<String>,
    /// The passkey routes' limiter: `fortify.limiters.passkeys`.
    pub passkeys: Option<String>,
    /// The email verification routes' limiter: `fortify.limiters.verification`, `6,1` when
    /// `None`.
    pub verification: Option<String>,
}

/// Custom paths of Fortify's routes, keyed like `fortify.paths`. `None` keeps Fortify's path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Paths {
    pub login: Option<String>,
    pub logout: Option<String>,
    pub password: PasswordPaths,
    pub register: Option<String>,
    pub verification: VerificationPaths,
    pub user_profile_information: UpdatePath,
    pub user_password: UpdatePath,
    pub two_factor: TwoFactorPaths,
    pub passkey: PasskeyPaths,
}

/// `fortify.paths.password`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct PasswordPaths {
    pub request: Option<String>,
    pub reset: Option<String>,
    pub email: Option<String>,
    pub update: Option<String>,
    pub confirm: Option<String>,
    pub confirmation: Option<String>,
}

/// `fortify.paths.verification`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct VerificationPaths {
    pub notice: Option<String>,
    pub verify: Option<String>,
    pub send: Option<String>,
}

/// `fortify.paths.user-profile-information` and `fortify.paths.user-password`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct UpdatePath {
    pub update: Option<String>,
}

/// `fortify.paths.two-factor`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct TwoFactorPaths {
    pub login: Option<String>,
    pub enable: Option<String>,
    pub confirm: Option<String>,
    pub disable: Option<String>,
    pub qr_code: Option<String>,
    pub secret_key: Option<String>,
    pub recovery_codes: Option<String>,
}

/// `fortify.paths.passkey`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct PasskeyPaths {
    pub login_options: Option<String>,
    pub login: Option<String>,
    pub confirm_options: Option<String>,
    pub confirm: Option<String>,
    pub registration_options: Option<String>,
    pub store: Option<String>,
    pub destroy: Option<String>,
}

/// Custom redirects after Fortify's actions: `fortify.redirects`. `None` falls back to
/// [`FortifyConfig::home`] (or the action's own default).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct Redirects {
    pub login: Option<String>,
    pub logout: Option<String>,
    pub password_confirmation: Option<String>,
    pub register: Option<String>,
    pub email_verification: Option<String>,
    pub password_reset: Option<String>,
}

impl Redirects {
    /// The redirect for a `fortify.redirects` key, such as `password-confirmation`.
    pub fn get(&self, name: &str) -> Option<&str> {
        match name {
            "login" => self.login.as_deref(),
            "logout" => self.logout.as_deref(),
            "password-confirmation" => self.password_confirmation.as_deref(),
            "register" => self.register.as_deref(),
            "email-verification" => self.email_verification.as_deref(),
            "password-reset" => self.password_reset.as_deref(),
            _ => None,
        }
    }
}

/// The passkey settings: `fortify.passkeys`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasskeysConfig {
    /// The relying party ID: the host of `APP_URL` by default.
    pub relying_party_id: Option<String>,
    /// The origins passkey ceremonies may come from: `APP_URL` by default.
    pub allowed_origins: Vec<String>,
    /// The secret that derives user handles: `PASSKEYS_USER_HANDLE_SECRET`, or else `APP_KEY`.
    pub user_handle_secret: Option<String>,
    /// The ceremony timeout, in milliseconds.
    pub timeout: u64,
}

/// `fortify.passkeys`, read from `APP_URL`, `PASSKEYS_USER_HANDLE_SECRET`, and `APP_KEY`.
fn passkeys_from_env(env: &Env) -> Option<PasskeysConfig> {
    let app_url = env.get::<String>("APP_URL");
    let relying_party_id = app_url.as_deref().and_then(host);

    Some(PasskeysConfig {
        relying_party_id,
        allowed_origins: app_url.into_iter().collect(),
        user_handle_secret: env
            .get::<String>("PASSKEYS_USER_HANDLE_SECRET")
            .or_else(|| env.get::<String>("APP_KEY")),
        timeout: 60_000,
    })
}

/// The host of a URL, as PHP's `parse_url($url, PHP_URL_HOST)` returns it.
fn host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, rest)| rest)?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
        _ => authority,
    };

    (!host.is_empty()).then(|| host.to_owned())
}

/// The Fortify section of the application handling the current request, job, or command.
pub(crate) fn current() -> FortifyConfig {
    laravel::config().section::<FortifyConfig>().clone()
}

#[cfg(test)]
mod tests {
    use super::host;

    #[test]
    fn the_host_of_a_url_is_its_authority_without_the_port() {
        assert_eq!(host("http://localhost").as_deref(), Some("localhost"));
        assert_eq!(host("https://app.test:8443/path").as_deref(), Some("app.test"));
        assert_eq!(host("localhost"), None);
    }
}
