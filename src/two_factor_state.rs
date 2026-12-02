//! `Laravel\Fortify\InteractsWithTwoFactorState`: the helper that Livewire and Jetstream
//! components use to disable a two-factor setup the user never confirmed.

use laravel::http::Request;

use crate::fortify::Fortify;
use crate::two_factor::TwoFactorAuthenticatable;

/// Keeps the session's two-factor state valid and handles its transitions: `ensureStateIsValid()`.
/// Call it on each render of the page that enables two-factor authentication. When confirmation
/// is on and the user left the page without confirming a setup they began, the setup is
/// disabled.
///
/// # Errors
///
/// Fails when the request has no session or the user can't be updated.
pub async fn ensure_two_factor_state_is_valid<U: TwoFactorAuthenticatable>(
    request: &Request,
    user: &mut U,
) -> laravel::Result<()> {
    if !Fortify::confirms_two_factor_authentication() {
        return Ok(());
    }

    let session = request.session()?;
    let current_time = laravel::now().timestamp().as_second();

    if !user.has_enabled_two_factor_authentication() {
        session.put("two_factor_empty_at", current_time);
    }

    // `hasJustBegunConfirmingTwoFactorAuthentication()`.
    let just_begun = user.two_factor_secret().is_some()
        && !user.two_factor_confirmed()
        && session.has("two_factor_empty_at")
        && session.get::<i64>("two_factor_confirming_at").is_none();
    if just_begun {
        session.put("two_factor_confirming_at", current_time);
    }

    // `neverFinishedConfirmingTwoFactorAuthentication()`.
    let never_finished = session.old::<serde_json::Value>("code").is_none()
        && !user.two_factor_confirmed()
        && session.get::<i64>("two_factor_confirming_at").unwrap_or(0) != current_time;
    if never_finished {
        crate::actions::disable_two_factor_authentication(user).await?;

        session.put("two_factor_empty_at", current_time);
        session.forget("two_factor_confirming_at");
    }

    Ok(())
}
