//! Fortify's default responses: `Laravel\Fortify\Http\Responses`.
//!
//! An application replaces any of them with
//! [`FortifyServiceProvider::respond_with`](crate::FortifyServiceProvider::respond_with), as it
//! binds its own class to a response contract in PHP.

use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::validation::InvalidInput;
use serde_json::json;

use crate::config;
use crate::fortify::Fortify;
use crate::input;
use crate::state::{ResponseContext, ResponseKind, State};

/// The password broker's statuses, as `Illuminate\Contracts\Auth\PasswordBroker` names them.
#[derive(Debug, Clone, Copy)]
pub struct PasswordStatus;

impl PasswordStatus {
    /// `PasswordBroker::RESET_LINK_SENT`.
    pub const RESET_LINK_SENT: &'static str = "passwords.sent";
    /// `PasswordBroker::PASSWORD_RESET`.
    pub const PASSWORD_RESET: &'static str = "passwords.reset";
    /// `PasswordBroker::INVALID_USER`.
    pub const INVALID_USER: &'static str = "passwords.user";
    /// `PasswordBroker::INVALID_TOKEN`.
    pub const INVALID_TOKEN: &'static str = "passwords.token";
    /// `PasswordBroker::RESET_THROTTLED`.
    pub const RESET_THROTTLED: &'static str = "passwords.throttled";

    /// The status's message, from Laravel's English `lang/en/passwords.php`: `trans($status)`.
    pub fn message(status: &str) -> String {
        match status {
            Self::PASSWORD_RESET => "Your password has been reset.",
            Self::RESET_LINK_SENT => "We have emailed your password reset link.",
            Self::RESET_THROTTLED => "Please wait before retrying.",
            Self::INVALID_TOKEN => "This password reset token is invalid.",
            Self::INVALID_USER => "We can't find a user with that email address.",
            other => other,
        }
        .to_owned()
    }
}

/// Renders the response for `kind`, the application's or Fortify's.
///
/// # Errors
///
/// Returns the response's error, such as the validation error of a failed response for a JSON
/// request, as PHP's responses throw a `ValidationException`.
pub(crate) fn respond(
    state: &State,
    kind: ResponseKind,
    request: &Request,
    context: ResponseContext,
) -> laravel::Result<Response> {
    match state.responses.get(&kind) {
        Some(respond) => respond(request, &context),
        None => default(kind, request, &context),
    }
}

/// Fortify's own response for `kind`.
///
/// # Errors
///
/// Returns the validation errors of the failed responses for JSON requests.
pub fn default(kind: ResponseKind, request: &Request, context: &ResponseContext) -> laravel::Result<Response> {
    let wants_json = request.wants_json();
    let status = context.status.as_deref().unwrap_or_default();

    Ok(match kind {
        ResponseKind::EmailVerificationNotificationSent => {
            if wants_json {
                empty(StatusCode::ACCEPTED)
            } else {
                back_with_status(Fortify::VERIFICATION_LINK_SENT)
            }
        }
        ResponseKind::FailedPasswordConfirmation => {
            let errors = InvalidInput::new().with("password", "The provided password was incorrect.");
            if wants_json {
                return Err(errors.into());
            }
            Redirect::back().with_errors(errors).into_response()
        }
        ResponseKind::FailedPasswordResetLinkRequest | ResponseKind::FailedPasswordReset => {
            let errors = InvalidInput::new().with("email", PasswordStatus::message(status));
            if wants_json {
                return Err(errors.into());
            }
            Redirect::back().with_input(request).with_errors(errors).into_response()
        }
        ResponseKind::FailedTwoFactorLogin => return failed_two_factor_login(request),
        ResponseKind::Lockout => return lockout(request, context.seconds.unwrap_or_default()),
        ResponseKind::Login => {
            if wants_json {
                Json(json!({ "two_factor": false })).into_response()
            } else {
                intended(request, &Fortify::redirects("login", None)).into_response()
            }
        }
        ResponseKind::Logout => {
            if wants_json {
                empty(StatusCode::NO_CONTENT)
            } else {
                Redirect::to(Fortify::redirects("logout", Some("/"))).into_response()
            }
        }
        ResponseKind::PasswordConfirmed => {
            if wants_json {
                empty(StatusCode::CREATED)
            } else {
                intended(request, &Fortify::redirects("password-confirmation", None)).into_response()
            }
        }
        ResponseKind::PasswordReset => {
            if wants_json {
                Json(json!({ "message": PasswordStatus::message(status) })).into_response()
            } else {
                let login = if config::current().views {
                    Some(laravel::url::route(crate::http::authenticated_session::create, ())?)
                } else {
                    None
                };

                Redirect::to(Fortify::redirects("password-reset", login.as_deref()))
                    .with("status", PasswordStatus::message(status))
                    .into_response()
            }
        }
        ResponseKind::PasswordUpdate => ok_or_back(wants_json, Fortify::PASSWORD_UPDATED),
        ResponseKind::ProfileInformationUpdated => ok_or_back(wants_json, Fortify::PROFILE_INFORMATION_UPDATED),
        ResponseKind::RecoveryCodesGenerated => ok_or_back(wants_json, Fortify::RECOVERY_CODES_GENERATED),
        ResponseKind::Register => {
            if wants_json {
                empty(StatusCode::CREATED)
            } else {
                intended(request, &Fortify::redirects("register", None)).into_response()
            }
        }
        ResponseKind::SuccessfulPasswordResetLinkRequest => {
            if wants_json {
                Json(json!({ "message": PasswordStatus::message(status) })).into_response()
            } else {
                back_with_status(&PasswordStatus::message(status))
            }
        }
        ResponseKind::TwoFactorConfirmed => ok_or_back(wants_json, Fortify::TWO_FACTOR_AUTHENTICATION_CONFIRMED),
        ResponseKind::TwoFactorDisabled => ok_or_back(wants_json, Fortify::TWO_FACTOR_AUTHENTICATION_DISABLED),
        ResponseKind::TwoFactorEnabled => ok_or_back(wants_json, Fortify::TWO_FACTOR_AUTHENTICATION_ENABLED),
        ResponseKind::TwoFactorLogin => {
            if wants_json {
                empty(StatusCode::NO_CONTENT)
            } else {
                intended(request, &Fortify::redirects("login", None)).into_response()
            }
        }
        ResponseKind::VerifyEmail => {
            if wants_json {
                empty(StatusCode::NO_CONTENT)
            } else {
                intended(
                    request,
                    &format!("{}?verified=1", Fortify::redirects("email-verification", None)),
                )
                .into_response()
            }
        }
    })
}

/// `FailedTwoFactorLoginResponse`: the error on `recovery_code` when the request filled it, or
/// else on `code`.
fn failed_two_factor_login(request: &Request) -> laravel::Result<Response> {
    let (key, message) = if input::filled(request, "recovery_code") {
        ("recovery_code", "The provided two factor recovery code was invalid.")
    } else {
        ("code", "The provided two factor authentication code was invalid.")
    };
    let errors = InvalidInput::new().with(key, message);

    if request.wants_json() {
        return Err(errors.into());
    }

    let challenge = laravel::url::route(crate::http::two_factor_authenticated_session::create, ())?;

    Ok(Redirect::to(challenge).with_errors(errors).into_response())
}

/// `LockoutResponse`: a validation error on the username field with a `429` status for JSON
/// requests, and a redirect back with the error for browsers, as Laravel renders a
/// `ValidationException` whose status is `429`.
fn lockout(request: &Request, seconds: u64) -> laravel::Result<Response> {
    let message = format!("Too many login attempts. Please try again in {seconds} seconds.");
    let errors = InvalidInput::new().with(config::current().username, message);

    if request.wants_json() {
        return Err(laravel::Error::new(StatusCode::TOO_MANY_REQUESTS, errors));
    }

    Err(errors.into())
}

/// A JSON response whose body is an empty string, as `new JsonResponse('', $status)` sends.
/// A `204` has no body at all.
pub(crate) fn empty(status: StatusCode) -> Response {
    if status == StatusCode::NO_CONTENT {
        return status.into_response();
    }

    (status, Json("")).into_response()
}

fn ok_or_back(wants_json: bool, status: &str) -> Response {
    if wants_json {
        empty(StatusCode::OK)
    } else {
        back_with_status(status)
    }
}

fn back_with_status(status: &str) -> Response {
    Redirect::back().with("status", status).into_response()
}

/// Redirects to the page the user tried to visit before logging in, or else to `default`:
/// `redirect()->intended($default)`.
pub fn intended(request: &Request, default: &str) -> Redirect {
    let intended = request
        .session()
        .ok()
        .and_then(|session| session.pull::<String>("url.intended"));

    Redirect::to(intended.unwrap_or_else(|| default.to_owned()))
}

/// `RedirectAsIntended`: redirects as intended, to the `fortify.redirects` entry `name` by default.
pub fn redirect_as_intended(request: &Request, name: &str) -> Response {
    intended(request, &Fortify::redirects(name, None)).into_response()
}
