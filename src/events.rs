//! The events Fortify dispatches: `Laravel\Fortify\Events`, and the framework's authentication
//! events that Fortify fires (`Illuminate\Auth\Events`), which Laravel Rust doesn't have.
//!
//! Listen for them as for any event. They carry the user, so name your user type:
//!
//! ```ignore
//! use laravel::event::{Event, listener};
//! use laravel_fortify::events::TwoFactorAuthenticationEnabled;
//!
//! #[listener]
//! pub async fn notify(event: Event<TwoFactorAuthenticationEnabled<User>>) {
//!     tracing::info!(user = event.user.id, "two-factor authentication enabled");
//! }
//! ```

use std::net::IpAddr;

use laravel::event::Event;
use laravel::hash::Password;

macro_rules! user_events {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        $(
            $(#[$doc])*
            #[derive(Debug, Clone, Event)]
            pub struct $name<U> {
                /// The user.
                pub user: U,
            }
        )*
    };
}

user_events! {
    /// The user updated their password through Fortify's route: `PasswordUpdatedViaController`.
    PasswordUpdatedViaController,
    /// New recovery codes were generated: `RecoveryCodesGenerated`.
    RecoveryCodesGenerated,
    /// A user with two-factor authentication logged in with their password, and must now give a
    /// code: `TwoFactorAuthenticationChallenged`.
    TwoFactorAuthenticationChallenged,
    /// The user confirmed two-factor authentication: `TwoFactorAuthenticationConfirmed`.
    TwoFactorAuthenticationConfirmed,
    /// The user disabled two-factor authentication: `TwoFactorAuthenticationDisabled`.
    TwoFactorAuthenticationDisabled,
    /// The user enabled two-factor authentication: `TwoFactorAuthenticationEnabled`.
    TwoFactorAuthenticationEnabled,
    /// A two-factor challenge got an invalid code: `TwoFactorAuthenticationFailed`.
    TwoFactorAuthenticationFailed,
    /// A two-factor challenge got a valid code or recovery code:
    /// `ValidTwoFactorAuthenticationCodeProvided`.
    ValidTwoFactorAuthenticationCodeProvided,
    /// A user registered: Laravel's `Illuminate\Auth\Events\Registered`.
    Registered,
    /// A user reset their password: Laravel's `Illuminate\Auth\Events\PasswordReset`.
    PasswordReset,
    /// A user verified their email address: Laravel's `Illuminate\Auth\Events\Verified`.
    Verified,
}

/// A recovery code was used and replaced: `RecoveryCodeReplaced`.
#[derive(Debug, Clone, Event)]
pub struct RecoveryCodeReplaced<U> {
    /// The user.
    pub user: U,
    /// The recovery code that was used.
    pub code: String,
}

/// A login failed: Laravel's `Illuminate\Auth\Events\Failed`, which Fortify fires when its login
/// pipeline rejects credentials.
#[derive(Debug, Clone, Event)]
pub struct Failed<U> {
    /// The guard: `fortify.guard`.
    pub guard: String,
    /// The user whose password didn't match, or `None` when no user was found.
    pub user: Option<U>,
    /// The credentials given.
    pub credentials: Credentials,
}

/// The credentials of a failed login.
#[derive(Debug, Clone)]
pub struct Credentials {
    /// The username field, as [`Fortify::username`](crate::Fortify::username) names it.
    pub field: String,
    /// The username given, if any.
    pub username: Option<String>,
    /// The password given.
    pub password: Password,
}

/// A client made too many login attempts: Laravel's `Illuminate\Auth\Events\Lockout`. PHP's event
/// holds the request; this one holds what Fortify's throttle key reads from it.
#[derive(Debug, Clone, Event)]
pub struct Lockout {
    /// The username given, if any.
    pub username: Option<String>,
    /// The client's IP address.
    pub ip: IpAddr,
}
