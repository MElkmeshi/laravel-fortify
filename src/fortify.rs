//! `Laravel\Fortify\Fortify`: the settings and helpers that the rest of the package reads.

use laravel::crypt;

use crate::config;
use crate::features::{Feature, Features};
use crate::state::State;

/// Fortify's helpers: `Laravel\Fortify\Fortify`.
///
/// The PHP class also holds the application's callbacks (`Fortify::authenticateUsing()`,
/// `Fortify::loginView()` and so on). In this crate those are methods of
/// [`FortifyServiceProvider`](crate::FortifyServiceProvider), which keeps them per application.
#[derive(Debug, Clone, Copy)]
pub struct Fortify;

impl Fortify {
    /// The status that [`PasswordUpdateResponse`](crate::ResponseKind::PasswordUpdate) flashes.
    pub const PASSWORD_UPDATED: &'static str = "password-updated";
    /// The status that the profile information response flashes.
    pub const PROFILE_INFORMATION_UPDATED: &'static str = "profile-information-updated";
    /// The status that the recovery codes response flashes.
    pub const RECOVERY_CODES_GENERATED: &'static str = "recovery-codes-generated";
    /// The status that the two-factor confirmed response flashes.
    pub const TWO_FACTOR_AUTHENTICATION_CONFIRMED: &'static str = "two-factor-authentication-confirmed";
    /// The status that the two-factor disabled response flashes.
    pub const TWO_FACTOR_AUTHENTICATION_DISABLED: &'static str = "two-factor-authentication-disabled";
    /// The status that the two-factor enabled response flashes.
    pub const TWO_FACTOR_AUTHENTICATION_ENABLED: &'static str = "two-factor-authentication-enabled";
    /// The status that the verification notification response flashes.
    pub const VERIFICATION_LINK_SENT: &'static str = "verification-link-sent";

    /// The request field that holds the username: `Fortify::username()`.
    pub fn username() -> String {
        config::current().username
    }

    /// The request field that holds the email address: `Fortify::email()`.
    pub fn email() -> String {
        config::current().email
    }

    /// The redirect for `redirect`, such as `login`, from `fortify.redirects`, or else `default`,
    /// or else `fortify.home`: `Fortify::redirects()`.
    pub fn redirects(redirect: &str, default: Option<&str>) -> String {
        let config = config::current();

        config
            .redirects
            .get(redirect)
            .or(default)
            .map_or(config.home.clone(), str::to_owned)
    }

    /// Whether two-factor authentication must be confirmed before it's enabled:
    /// `Fortify::confirmsTwoFactorAuthentication()`.
    pub fn confirms_two_factor_authentication() -> bool {
        Features::option_enabled(Features::TWO_FACTOR_AUTHENTICATION, "confirm")
    }

    /// The two-factor options, when the feature is enabled.
    pub(crate) fn two_factor_options() -> Option<crate::TwoFactorOptions> {
        config::current()
            .features
            .into_iter()
            .find_map(|feature| match feature {
                Feature::TwoFactorAuthentication(options) => Some(options),
                _ => None,
            })
    }

    /// Encrypts a value with the encrypter that
    /// [`encrypt_using`](crate::FortifyServiceProvider::encrypt_using) set, or else the
    /// application's: `Fortify::currentEncrypter()->encrypt()`.
    ///
    /// Like PHP's `encrypt()`, the value is serialized (as PHP's `serialize()` writes a string)
    /// before it's encrypted, so a database shared with a PHP application reads the same values.
    ///
    /// # Errors
    ///
    /// Fails when the value can't be encrypted, such as without an application key.
    pub async fn encrypt(value: &str) -> laravel::Result<String> {
        let serialized = format!("s:{}:\"{value}\";", value.len());

        match State::encrypter().await? {
            Some(encrypter) => Ok(encrypter.encrypt_string(&serialized)?),
            None => crypt::encrypt_string(&serialized),
        }
    }

    /// Decrypts a value that [`encrypt`](Self::encrypt) encrypted:
    /// `Fortify::currentEncrypter()->decrypt()`.
    ///
    /// # Errors
    ///
    /// Fails when the payload can't be decrypted.
    pub async fn decrypt(payload: &str) -> laravel::Result<String> {
        let decrypted = match State::encrypter().await? {
            Some(encrypter) => encrypter.decrypt_string(payload)?,
            None => crypt::decrypt_string(payload)?,
        };

        Ok(unserialize(decrypted))
    }
}

/// The string that PHP's `serialize()` wrote, or the value itself when it isn't a serialized
/// string.
fn unserialize(value: String) -> String {
    let Some(rest) = value.strip_prefix("s:") else {
        return value;
    };
    let Some((length, rest)) = rest.split_once(':') else {
        return value;
    };
    let Ok(length) = length.parse::<usize>() else {
        return value;
    };

    match rest
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix("\";"))
        .filter(|inner| inner.len() == length)
    {
        Some(inner) => inner.to_owned(),
        None => value,
    }
}

#[cfg(test)]
mod tests {
    use super::unserialize;

    #[test]
    fn serialized_strings_are_unserialized() {
        assert_eq!(unserialize("s:5:\"hello\";".to_owned()), "hello");
        assert_eq!(unserialize("s:7:\"a\"b;c:d\";".to_owned()), "a\"b;c:d");
        assert_eq!(unserialize("plain".to_owned()), "plain");
        assert_eq!(unserialize("s:9:\"hello\";".to_owned()), "s:9:\"hello\";");
    }
}
