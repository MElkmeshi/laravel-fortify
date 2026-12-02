//! The parts of the password broker that Laravel Rust's `Passwords` doesn't expose.

use laravel::auth::Authenticatable;

/// Deletes the user's password reset token: `PasswordBroker::deleteToken()`.
///
/// Laravel Rust keeps reset tokens in the cache under `password_reset:web:{id}`; forgetting the key
/// makes the user's reset link stop working.
///
/// # Errors
///
/// Fails when the cache fails.
pub(crate) async fn delete_token<U: Authenticatable>(user: &U) -> laravel::Result<()> {
    let id = match serde_json::to_value(user.auth_id())? {
        serde_json::Value::String(id) => id,
        id => id.to_string(),
    };

    laravel::cache::forget(&format!("password_reset:web:{id}")).await?;

    Ok(())
}
