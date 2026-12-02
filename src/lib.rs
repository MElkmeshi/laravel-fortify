//! Laravel Fortify for Laravel Rust: a frontend agnostic authentication backend.
//!
//! A community port of [Laravel Fortify](https://github.com/laravel/fortify) by Rivervo. See the
//! README for installation and usage.

pub mod actions;
mod broker;
mod config;
mod console;
pub mod contracts;
mod errors;
pub mod events;
mod features;
mod fortify;
mod hooks;
pub mod http;
pub mod input;
mod login_rate_limiter;
mod middleware;
mod passkeys;
/// `Laravel\Fortify\PasskeyAuthenticatable` and the passkeys provider, from laravel-passkey.
pub use laravel_passkey::{PasskeyAuthenticatable, PasskeysServiceProvider};
mod provider;
mod routes;
pub mod rules;
mod state;
mod store;
mod two_factor;
mod two_factor_state;
pub use two_factor_state::ensure_two_factor_state_is_valid;

pub use config::{
    FortifyConfig, Limiters, PasskeyPaths, PasskeysConfig, PasswordPaths, Paths, Redirects, TwoFactorPaths, UpdatePath,
    VerificationPaths,
};
pub use errors::Misconfigured;
pub use features::{Feature, Features, PasskeyOptions, TwoFactorOptions};
pub use fortify::Fortify;
#[doc(hidden)]
pub use hooks::Hooks;
pub use hooks::{LoginNext, LoginRequest, LoginStep};
pub use login_rate_limiter::LoginRateLimiter;
pub use middleware::RequirePassword;
pub use provider::{FortifyServiceProvider, pages, verification_pages};
#[doc(hidden)]
pub use state::State;
pub use state::{ResponseContext, ResponseKind, ViewKind};
pub use two_factor::{RecoveryCode, TwoFactorAuthenticatable, TwoFactorAuthenticationProvider};
