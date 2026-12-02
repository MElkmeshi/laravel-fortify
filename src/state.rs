//! The application's Fortify settings that aren't configuration values: views, responses, rate
//! limiters, the encrypter, and the two-factor provider.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use laravel::crypt::Encrypter;
use laravel::http::middleware::Throttle;
use laravel::http::{Request, Response};

use crate::contracts::TwoFactorAuthenticationProvider;

/// Renders one of Fortify's responses: the closure that replaces a response contract's binding.
pub type RespondUsing = Arc<dyn Fn(&Request, &ResponseContext) -> laravel::Result<Response> + Send + Sync>;

/// Renders one of Fortify's views: the closure given to `Fortify::loginView()` and friends.
pub type RenderUsing = Arc<dyn Fn(&Request) -> laravel::Result<Response> + Send + Sync>;

/// Builds the throttle of a named rate limiter for a request: `RateLimiter::for($name, ..)`.
pub type LimiterUsing = Arc<dyn Fn(&Request) -> Throttle + Send + Sync>;

/// Generates a recovery code: `Fortify::generateRecoveryCodesUsing()`.
pub type RecoveryCodeGenerator = Arc<dyn Fn() -> String + Send + Sync>;

/// The response contracts that an application may replace, one per
/// `Laravel\Fortify\Contracts\*Response` interface that Fortify's service provider binds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResponseKind {
    /// `EmailVerificationNotificationSentResponse`.
    EmailVerificationNotificationSent,
    /// `FailedPasswordConfirmationResponse`.
    FailedPasswordConfirmation,
    /// `FailedPasswordResetLinkRequestResponse`, with the broker status.
    FailedPasswordResetLinkRequest,
    /// `FailedPasswordResetResponse`, with the broker status.
    FailedPasswordReset,
    /// `FailedTwoFactorLoginResponse`.
    FailedTwoFactorLogin,
    /// `LockoutResponse`, with the seconds until the next attempt.
    Lockout,
    /// `LoginResponse`.
    Login,
    /// `LogoutResponse`.
    Logout,
    /// `PasswordConfirmedResponse`.
    PasswordConfirmed,
    /// `PasswordResetResponse`, with the broker status.
    PasswordReset,
    /// `PasswordUpdateResponse`.
    PasswordUpdate,
    /// `ProfileInformationUpdatedResponse`.
    ProfileInformationUpdated,
    /// `RecoveryCodesGeneratedResponse`.
    RecoveryCodesGenerated,
    /// `RegisterResponse`.
    Register,
    /// `SuccessfulPasswordResetLinkRequestResponse`, with the broker status.
    SuccessfulPasswordResetLinkRequest,
    /// `TwoFactorConfirmedResponse`.
    TwoFactorConfirmed,
    /// `TwoFactorDisabledResponse`.
    TwoFactorDisabled,
    /// `TwoFactorEnabledResponse`.
    TwoFactorEnabled,
    /// `TwoFactorLoginResponse`.
    TwoFactorLogin,
    /// `VerifyEmailResponse`.
    VerifyEmail,
}

/// What a response knows besides the request, as the PHP responses' constructor arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseContext {
    /// The password broker's status, such as `passwords.sent`, for the password reset responses.
    pub status: Option<String>,
    /// The seconds until the next login attempt, for the lockout response.
    pub seconds: Option<u64>,
}

/// The views that Fortify's `GET` routes return, one per `*ViewResponse` contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ViewKind {
    /// `Fortify::loginView()`.
    Login,
    /// `Fortify::twoFactorChallengeView()`.
    TwoFactorChallenge,
    /// `Fortify::registerView()`.
    Register,
    /// `Fortify::requestPasswordResetLinkView()`.
    RequestPasswordResetLink,
    /// `Fortify::resetPasswordView()`.
    ResetPassword,
    /// `Fortify::verifyEmailView()`.
    VerifyEmail,
    /// `Fortify::confirmPasswordView()`.
    ConfirmPassword,
}

impl ViewKind {
    /// The contract's name, for the error when the application didn't give a view.
    pub(crate) const fn contract(self) -> &'static str {
        match self {
            Self::Login => "LoginViewResponse",
            Self::TwoFactorChallenge => "TwoFactorChallengeViewResponse",
            Self::Register => "RegisterViewResponse",
            Self::RequestPasswordResetLink => "RequestPasswordResetLinkViewResponse",
            Self::ResetPassword => "ResetPasswordViewResponse",
            Self::VerifyEmail => "VerifyEmailViewResponse",
            Self::ConfirmPassword => "ConfirmPasswordViewResponse",
        }
    }

    /// The method that sets the view, for the same error.
    pub(crate) const fn method(self) -> &'static str {
        match self {
            Self::Login => "login_view",
            Self::TwoFactorChallenge => "two_factor_challenge_view",
            Self::Register => "register_view",
            Self::RequestPasswordResetLink => "request_password_reset_link_view",
            Self::ResetPassword => "reset_password_view",
            Self::VerifyEmail => "verify_email_view",
            Self::ConfirmPassword => "confirm_password_view",
        }
    }
}

/// A view: a template name, or a closure: the argument of `Fortify::loginView()`.
#[derive(Clone)]
pub enum ViewSpec {
    /// A view name, rendered with the request's data.
    Name(String),
    /// A closure that returns the response.
    Using(RenderUsing),
}

impl fmt::Debug for ViewSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.debug_tuple("Name").field(name).finish(),
            Self::Using(_) => f.debug_tuple("Using").finish_non_exhaustive(),
        }
    }
}

/// Fortify's per-application state, which the provider registers as a container instance.
#[doc(hidden)]
#[derive(Clone)]
pub struct State {
    pub(crate) views: HashMap<ViewKind, ViewSpec>,
    pub(crate) responses: HashMap<ResponseKind, RespondUsing>,
    pub(crate) limiters: HashMap<String, LimiterUsing>,
    pub(crate) encrypter: Option<Encrypter>,
    pub(crate) recovery_code_generator: Option<RecoveryCodeGenerator>,
    pub(crate) two_factor_provider: Arc<dyn TwoFactorAuthenticationProvider>,
    /// Whether the session holds a user to challenge for a two-factor code, for the user type.
    pub(crate) has_challenged_user: Option<HasChallengedUser>,
}

/// Whether the request's session holds a user to challenge, for the user type that Fortify logs in.
pub(crate) type HasChallengedUser = for<'a> fn(&'a Request) -> crate::contracts::BoxFuture<'a, laravel::Result<bool>>;

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("views", &self.views)
            .field("responses", &self.responses.keys().collect::<Vec<_>>())
            .field("limiters", &self.limiters.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl State {
    pub(crate) fn new() -> Self {
        Self {
            views: HashMap::new(),
            responses: HashMap::new(),
            limiters: HashMap::new(),
            encrypter: None,
            recovery_code_generator: None,
            two_factor_provider: Arc::new(crate::two_factor::TwoFactorAuthenticationProvider::new()),
            has_challenged_user: None,
        }
    }

    /// The state of the current application.
    ///
    /// # Errors
    ///
    /// Fails when the application doesn't register Fortify's provider.
    pub(crate) async fn current() -> laravel::Result<Arc<Self>> {
        let state = laravel::container::resolve::<Self>().await.map_err(|_| {
            crate::errors::fail("Fortify isn't registered: add `FortifyServiceProvider` in `with_providers`")
        })?;

        Ok(Arc::from(state))
    }

    /// The encrypter that `encrypt_using` set, if any.
    pub(crate) async fn encrypter() -> laravel::Result<Option<Encrypter>> {
        match laravel::container::resolve::<Self>().await {
            Ok(state) => Ok(state.encrypter.clone()),
            Err(_) => Ok(None),
        }
    }
}
