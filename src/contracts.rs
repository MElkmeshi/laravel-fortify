//! The actions an application implements, and the services it may replace:
//! `Laravel\Fortify\Contracts`.
//!
//! PHP passes the request's input to the actions as an array (`$request->all()`). Here they get the
//! request itself, so they validate it with Laravel's validation (`request.validate::<T>()`),
//! which redirects a browser back with the errors and gives a JSON client a `422`, as
//! `Validator::make($input, ..)->validate()` does.

use std::future::Future;
use std::pin::Pin;

use laravel::http::Request;

/// A boxed future, as the type-erased contracts return them.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Creates a newly registered user: `Laravel\Fortify\Contracts\CreatesNewUsers`.
///
/// ```ignore
/// use laravel::hash::Password;
/// use laravel::model::create;
/// use laravel::prelude::*;
/// use laravel_fortify::contracts::CreatesNewUsers;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// struct NewUser {
///     #[validate(required, max_length(255))]
///     name: String,
///     #[validate(required, email, max_length(255), unique(User::email))]
///     email: String,
///     #[validate(required, password, confirmed)]
///     password: Password,
/// }
///
/// pub struct CreateNewUser;
///
/// impl CreatesNewUsers<User> for CreateNewUser {
///     async fn create(&self, request: &Request) -> laravel::Result<User> {
///         let input: NewUser = request.validate().await?;
///
///         create!(User { name: &input.name, email: &input.email, password: &input.password }).await
///     }
/// }
/// ```
pub trait CreatesNewUsers<U>: Send + Sync + 'static {
    /// Validates and creates a newly registered user.
    fn create(&self, request: &Request) -> impl Future<Output = laravel::Result<U>> + Send;
}

/// Updates a user's profile information:
/// `Laravel\Fortify\Contracts\UpdatesUserProfileInformation`.
pub trait UpdatesUserProfileInformation<U>: Send + Sync + 'static {
    /// Validates and updates the user's profile information.
    fn update(&self, user: &U, request: &Request) -> impl Future<Output = laravel::Result<()>> + Send;
}

/// Updates a user's password: `Laravel\Fortify\Contracts\UpdatesUserPasswords`.
pub trait UpdatesUserPasswords<U>: Send + Sync + 'static {
    /// Validates and updates the user's password.
    fn update(&self, user: &U, request: &Request) -> impl Future<Output = laravel::Result<()>> + Send;
}

/// Resets a user's forgotten password: `Laravel\Fortify\Contracts\ResetsUserPasswords`.
pub trait ResetsUserPasswords<U>: Send + Sync + 'static {
    /// Validates and resets the user's forgotten password.
    fn reset(&self, user: &U, request: &Request) -> impl Future<Output = laravel::Result<()>> + Send;
}

/// Generates and verifies two-factor codes:
/// `Laravel\Fortify\Contracts\TwoFactorAuthenticationProvider`.
///
/// [`TwoFactorAuthenticationProvider`](crate::TwoFactorAuthenticationProvider) is the default,
/// time-based (TOTP) implementation. Replace it with
/// [`FortifyServiceProvider::two_factor_authentication_provider`](crate::FortifyServiceProvider::two_factor_authentication_provider).
pub trait TwoFactorAuthenticationProvider: Send + Sync + 'static {
    /// Generates a new secret key of `length` Base32 characters.
    fn generate_secret_key(&self, length: usize) -> String;

    /// The `otpauth://` URL that authenticator apps scan.
    fn qr_code_url(&self, company_name: &str, company_email: &str, secret: &str) -> String;

    /// Whether `code` is valid for `secret`. A code that was already used isn't valid again.
    fn verify<'a>(&'a self, secret: &'a str, code: &'a str) -> BoxFuture<'a, laravel::Result<bool>>;
}

// --- Type erasure ---------------------------------------------------------------------------------

/// [`CreatesNewUsers`], without its future's type.
pub(crate) trait DynCreatesNewUsers<U>: Send + Sync {
    fn create<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, laravel::Result<U>>;
}

impl<U: 'static, T: CreatesNewUsers<U>> DynCreatesNewUsers<U> for T {
    fn create<'a>(&'a self, request: &'a Request) -> BoxFuture<'a, laravel::Result<U>> {
        Box::pin(CreatesNewUsers::create(self, request))
    }
}

/// An action that takes the user and the request: the other three contracts, without their
/// futures' types.
pub(crate) trait DynUserAction<U>: Send + Sync {
    fn run<'a>(&'a self, user: &'a U, request: &'a Request) -> BoxFuture<'a, laravel::Result<()>>;
}

/// [`UpdatesUserProfileInformation`] as a [`DynUserAction`].
pub(crate) struct ProfileAction<T>(pub T);
/// [`UpdatesUserPasswords`] as a [`DynUserAction`].
pub(crate) struct PasswordAction<T>(pub T);
/// [`ResetsUserPasswords`] as a [`DynUserAction`].
pub(crate) struct ResetAction<T>(pub T);

impl<U: Sync + 'static, T: UpdatesUserProfileInformation<U>> DynUserAction<U> for ProfileAction<T> {
    fn run<'a>(&'a self, user: &'a U, request: &'a Request) -> BoxFuture<'a, laravel::Result<()>> {
        Box::pin(self.0.update(user, request))
    }
}

impl<U: Sync + 'static, T: UpdatesUserPasswords<U>> DynUserAction<U> for PasswordAction<T> {
    fn run<'a>(&'a self, user: &'a U, request: &'a Request) -> BoxFuture<'a, laravel::Result<()>> {
        Box::pin(self.0.update(user, request))
    }
}

impl<U: Sync + 'static, T: ResetsUserPasswords<U>> DynUserAction<U> for ResetAction<T> {
    fn run<'a>(&'a self, user: &'a U, request: &'a Request) -> BoxFuture<'a, laravel::Result<()>> {
        Box::pin(self.0.reset(user, request))
    }
}
