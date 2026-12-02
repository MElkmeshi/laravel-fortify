//! The application's actions and callbacks for its user type, and the login pipeline.

use std::fmt;
use std::sync::Arc;

use laravel::auth::Auth;
use laravel::axum::extract::FromRequestParts;
use laravel::axum::http::request::Parts;
use laravel::container::Inject;
use laravel::hash::Password;
use laravel::http::{Request, Response};
use laravel::routing::Router;

use crate::contracts::{BoxFuture, DynCreatesNewUsers, DynUserAction};
use crate::routes::RouteSetup;
use crate::state::State;
use crate::two_factor::TwoFactorAuthenticatable;

/// Validates login credentials and returns the user: `Fortify::authenticateUsing()`.
pub(crate) type AuthenticateUsing<U> =
    Arc<dyn Fn(&Request) -> BoxFuture<'static, laravel::Result<Option<U>>> + Send + Sync>;

/// Builds the login pipeline for a request: `Fortify::authenticateThrough()`.
pub(crate) type AuthenticateThrough<U> = Arc<dyn Fn(&Request) -> Vec<Arc<dyn LoginStep<U>>> + Send + Sync>;

/// Confirms a user's password: `Fortify::confirmPasswordsUsing()`.
pub(crate) type ConfirmPasswordsUsing<U> =
    Arc<dyn Fn(U, Option<Password>) -> BoxFuture<'static, laravel::Result<bool>> + Send + Sync>;

/// Sends a verification link to a user, after their registration.
pub(crate) type SendLink<U> = Box<dyn FnOnce(U) -> BoxFuture<'static, laravel::Result<()>> + Send>;

/// The email verification support of a user type that derives `MustVerifyEmail`.
pub(crate) struct Verification<U> {
    /// Registers the verification routes.
    pub(crate) routes: fn(&mut Router, &RouteSetup),
    /// Prepares to send a verification link, from a request's parts.
    pub(crate) sender: for<'a> fn(&'a mut Parts) -> BoxFuture<'a, laravel::Result<SendLink<U>>>,
}

impl<U> Clone for Verification<U> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<U> Copy for Verification<U> {}

/// The application's actions and callbacks for its user type `U`, which the provider registers as
/// a container instance.
#[doc(hidden)]
pub struct Hooks<U> {
    pub(crate) creates_new_users: Option<Arc<dyn DynCreatesNewUsers<U>>>,
    pub(crate) updates_user_profile_information: Option<Arc<dyn DynUserAction<U>>>,
    pub(crate) updates_user_passwords: Option<Arc<dyn DynUserAction<U>>>,
    pub(crate) resets_user_passwords: Option<Arc<dyn DynUserAction<U>>>,
    pub(crate) authenticate_using: Option<AuthenticateUsing<U>>,
    pub(crate) authenticate_through: Option<AuthenticateThrough<U>>,
    pub(crate) confirm_passwords_using: Option<ConfirmPasswordsUsing<U>>,
    pub(crate) redirect_if_two_factor_authenticatable: Arc<dyn LoginStep<U>>,
    pub(crate) verification: Option<Verification<U>>,
}

impl<U> Clone for Hooks<U> {
    fn clone(&self) -> Self {
        Self {
            creates_new_users: self.creates_new_users.clone(),
            updates_user_profile_information: self.updates_user_profile_information.clone(),
            updates_user_passwords: self.updates_user_passwords.clone(),
            resets_user_passwords: self.resets_user_passwords.clone(),
            authenticate_using: self.authenticate_using.clone(),
            authenticate_through: self.authenticate_through.clone(),
            confirm_passwords_using: self.confirm_passwords_using.clone(),
            redirect_if_two_factor_authenticatable: Arc::clone(&self.redirect_if_two_factor_authenticatable),
            verification: self.verification,
        }
    }
}

impl<U> fmt::Debug for Hooks<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hooks")
            .field("creates_new_users", &self.creates_new_users.is_some())
            .field("authenticate_using", &self.authenticate_using.is_some())
            .field("authenticate_through", &self.authenticate_through.is_some())
            .field("verification", &self.verification.is_some())
            .finish_non_exhaustive()
    }
}

impl<U: TwoFactorAuthenticatable> Hooks<U> {
    pub(crate) fn new() -> Self {
        Self {
            creates_new_users: None,
            updates_user_profile_information: None,
            updates_user_passwords: None,
            resets_user_passwords: None,
            authenticate_using: None,
            authenticate_through: None,
            confirm_passwords_using: None,
            redirect_if_two_factor_authenticatable: Arc::new(crate::actions::RedirectIfTwoFactorAuthenticatable),
            verification: None,
        }
    }
}

// --- The login pipeline ---------------------------------------------------------------------------

/// The login request that passes through the login pipeline: `Laravel\Fortify\Http\Requests\LoginRequest`.
pub struct LoginRequest<U: TwoFactorAuthenticatable> {
    pub(crate) request: Request,
    pub(crate) auth: Auth<U>,
    pub(crate) hooks: Arc<Hooks<U>>,
    pub(crate) state: Arc<State>,
}

impl<U: TwoFactorAuthenticatable> fmt::Debug for LoginRequest<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest").finish_non_exhaustive()
    }
}

impl<U: TwoFactorAuthenticatable> LoginRequest<U> {
    /// The HTTP request.
    pub const fn request(&self) -> &Request {
        &self.request
    }

    /// The HTTP request, to change its input, as `$request->merge()` does.
    pub const fn request_mut(&mut self) -> &mut Request {
        &mut self.request
    }

    /// The session guard: the `StatefulGuard` that Fortify's actions receive.
    pub const fn auth(&self) -> &Auth<U> {
        &self.auth
    }

    /// The input value at `key`, as a string: `$request->input($key)`.
    pub fn input(&self, key: &str) -> Option<String> {
        crate::input::string(&self.request, key)
    }

    /// Whether the input value at `key` is truthy: `$request->boolean($key)`.
    pub fn boolean(&self, key: &str) -> bool {
        crate::input::boolean(&self.request, key)
    }
}

/// One pipe of the login pipeline, such as [`AttemptToAuthenticate`](crate::actions::AttemptToAuthenticate):
/// a class with a `handle($request, $next)` method in PHP.
///
/// Return `next.run(request).await` to continue, or a response to stop the login.
pub trait LoginStep<U: TwoFactorAuthenticatable>: Send + Sync + 'static {
    /// Handles the login request.
    fn handle<'a>(
        &'a self,
        request: LoginRequest<U>,
        next: LoginNext<'a, U>,
    ) -> BoxFuture<'a, laravel::Result<Response>>;
}

/// The rest of the login pipeline, which ends with the login response.
pub struct LoginNext<'a, U: TwoFactorAuthenticatable> {
    pub(crate) steps: &'a [Arc<dyn LoginStep<U>>],
}

impl<U: TwoFactorAuthenticatable> fmt::Debug for LoginNext<'_, U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginNext").field("steps", &self.steps.len()).finish()
    }
}

impl<'a, U: TwoFactorAuthenticatable> LoginNext<'a, U> {
    /// Passes the request to the next pipe, or, after the last one, returns the login response.
    pub fn run(self, request: LoginRequest<U>) -> BoxFuture<'a, laravel::Result<Response>> {
        match self.steps.split_first() {
            Some((step, rest)) => step.handle(request, LoginNext { steps: rest }),
            None => Box::pin(async move {
                crate::http::responses::respond(
                    &request.state,
                    crate::ResponseKind::Login,
                    &request.request,
                    crate::ResponseContext::default(),
                )
            }),
        }
    }
}

// --- Extractors -----------------------------------------------------------------------------------

/// Sends a newly registered user a verification link, when the user type verifies emails: what
/// Laravel's `SendEmailVerificationNotification` listener does on `Registered`.
pub(crate) struct VerificationSender<U>(pub(crate) Option<SendLink<U>>);

impl<U: TwoFactorAuthenticatable, S: Send + Sync> FromRequestParts<S> for VerificationSender<U> {
    type Rejection = laravel::Error;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let hooks = Inject::<Hooks<U>>::from_request_parts(parts, state).await?;
        match hooks.verification {
            Some(verification) => Ok(Self(Some((verification.sender)(parts).await?))),
            None => Ok(Self(None)),
        }
    }
}
