//! Fortify's features: `Laravel\Fortify\Features`.

use crate::config::{self, FortifyConfig};

/// A feature that Fortify can enable, listed in [`FortifyConfig::features`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Feature {
    /// Users can register: `Features::registration()`.
    Registration,
    /// Users can reset their passwords: `Features::resetPasswords()`.
    ResetPasswords,
    /// Users verify their email addresses: `Features::emailVerification()`.
    EmailVerification,
    /// Users can update their profile information: `Features::updateProfileInformation()`.
    UpdateProfileInformation,
    /// Users can update their passwords: `Features::updatePasswords()`.
    UpdatePasswords,
    /// Users can enable two-factor authentication: `Features::twoFactorAuthentication($options)`.
    TwoFactorAuthentication(TwoFactorOptions),
    /// Users can log in with passkeys: `Features::passkeys($options)`. The passkey routes need
    /// `FortifyServiceProvider::passkeys` too, with the user type's passkeys provider; without it
    /// the feature registers nothing.
    Passkeys(PasskeyOptions),
}

impl Feature {
    /// The feature's name in `fortify.features`, such as `two-factor-authentication`.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Registration => Features::REGISTRATION,
            Self::ResetPasswords => Features::RESET_PASSWORDS,
            Self::EmailVerification => Features::EMAIL_VERIFICATION,
            Self::UpdateProfileInformation => Features::UPDATE_PROFILE_INFORMATION,
            Self::UpdatePasswords => Features::UPDATE_PASSWORDS,
            Self::TwoFactorAuthentication(_) => Features::TWO_FACTOR_AUTHENTICATION,
            Self::Passkeys(_) => Features::PASSKEYS,
        }
    }

    /// Every feature, as the package's `config/fortify.php` enables them.
    pub fn defaults() -> Vec<Self> {
        vec![
            Self::Registration,
            Self::ResetPasswords,
            Self::EmailVerification,
            Self::UpdateProfileInformation,
            Self::UpdatePasswords,
            Self::TwoFactorAuthentication(TwoFactorOptions::default()),
            Self::Passkeys(PasskeyOptions::default()),
        ]
    }

    /// Whether the feature sets an option to `true`, as `config("fortify-options.{feature}.{option}")
    /// === true` checks it.
    fn option(&self, option: &str) -> bool {
        match (self, option) {
            (Self::TwoFactorAuthentication(options), "confirm") => options.confirm,
            (Self::TwoFactorAuthentication(options), "confirmPassword") => options.confirm_password,
            (Self::Passkeys(options), "confirmPassword") => options.confirm_password == Some(true),
            _ => false,
        }
    }
}

/// The options of [`Feature::TwoFactorAuthentication`]: the array passed to
/// `Features::twoFactorAuthentication()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorOptions {
    /// Users confirm two-factor authentication with a code before it's enabled: `confirm`.
    pub confirm: bool,
    /// The two-factor management routes require a recent password confirmation:
    /// `confirmPassword`.
    pub confirm_password: bool,
    /// The number of 30-second steps before and after the current one whose codes are accepted:
    /// `window`. `None` keeps the default of 1.
    pub window: Option<u32>,
    /// The length of new secret keys, in Base32 characters: `secret-length`, 16 by default.
    pub secret_length: usize,
}

impl Default for TwoFactorOptions {
    fn default() -> Self {
        Self {
            confirm: false,
            confirm_password: false,
            window: None,
            secret_length: 16,
        }
    }
}

impl TwoFactorOptions {
    /// The default options: no confirmation, no password confirmation, a window of 1, and
    /// 16-character secrets.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `confirm`.
    #[must_use]
    pub const fn confirm(mut self, confirm: bool) -> Self {
        self.confirm = confirm;
        self
    }

    /// Sets `confirmPassword`.
    #[must_use]
    pub const fn confirm_password(mut self, confirm_password: bool) -> Self {
        self.confirm_password = confirm_password;
        self
    }

    /// Sets `window`.
    #[must_use]
    pub const fn window(mut self, window: u32) -> Self {
        self.window = Some(window);
        self
    }

    /// Sets `secret-length`.
    #[must_use]
    pub const fn secret_length(mut self, secret_length: usize) -> Self {
        self.secret_length = secret_length;
        self
    }
}

/// The options of [`Feature::Passkeys`]: the array passed to `Features::passkeys()`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasskeyOptions {
    /// The passkey management routes require a recent password confirmation:
    /// `confirmPassword`, `true` when `None`.
    pub confirm_password: Option<bool>,
}

/// Checks which features the application enables: `Laravel\Fortify\Features`.
#[derive(Debug, Clone, Copy)]
pub struct Features;

impl Features {
    /// `registration`.
    pub const REGISTRATION: &'static str = "registration";
    /// `reset-passwords`.
    pub const RESET_PASSWORDS: &'static str = "reset-passwords";
    /// `email-verification`.
    pub const EMAIL_VERIFICATION: &'static str = "email-verification";
    /// `update-profile-information`.
    pub const UPDATE_PROFILE_INFORMATION: &'static str = "update-profile-information";
    /// `update-passwords`.
    pub const UPDATE_PASSWORDS: &'static str = "update-passwords";
    /// `two-factor-authentication`.
    pub const TWO_FACTOR_AUTHENTICATION: &'static str = "two-factor-authentication";
    /// `passkeys`.
    pub const PASSKEYS: &'static str = "passkeys";

    /// Whether the feature named `feature`, such as [`Features::REGISTRATION`], is enabled in the
    /// current application's configuration: `Features::enabled()`.
    pub fn enabled(feature: &str) -> bool {
        Self::enabled_in(&config::current(), feature)
    }

    /// Whether `config` enables the feature named `feature`.
    pub fn enabled_in(config: &FortifyConfig, feature: &str) -> bool {
        Self::find(config, feature).is_some()
    }

    /// Whether the feature is enabled and sets the option to `true`: `Features::optionEnabled()`.
    /// The options are `confirm` and `confirmPassword` of two-factor authentication, and
    /// `confirmPassword` of passkeys.
    pub fn option_enabled(feature: &str, option: &str) -> bool {
        Self::option_enabled_in(&config::current(), feature, option)
    }

    /// [`option_enabled`](Self::option_enabled) for `config`.
    pub fn option_enabled_in(config: &FortifyConfig, feature: &str, option: &str) -> bool {
        Self::find(config, feature).is_some_and(|enabled| enabled.option(option))
    }

    /// Whether passkey management needs a recent password confirmation:
    /// `config('fortify-options.passkeys.confirmPassword', true)`.
    pub(crate) fn passkeys_confirm_password(config: &FortifyConfig) -> bool {
        match Self::find(config, Self::PASSKEYS) {
            Some(Feature::Passkeys(options)) => options.confirm_password.unwrap_or(true),
            _ => true,
        }
    }

    /// Whether any feature needs "profile" management: `Features::hasProfileFeatures()`.
    pub fn has_profile_features() -> bool {
        [
            Self::UPDATE_PROFILE_INFORMATION,
            Self::UPDATE_PASSWORDS,
            Self::TWO_FACTOR_AUTHENTICATION,
            Self::PASSKEYS,
        ]
        .into_iter()
        .any(Self::enabled)
    }

    /// Whether users can update their profile information:
    /// `Features::canUpdateProfileInformation()`.
    pub fn can_update_profile_information() -> bool {
        Self::enabled(Self::UPDATE_PROFILE_INFORMATION)
    }

    /// Whether any security feature is enabled: `Features::hasSecurityFeatures()`.
    pub fn has_security_features() -> bool {
        Self::enabled(Self::UPDATE_PASSWORDS)
            || Self::can_manage_two_factor_authentication()
            || Self::can_manage_passkeys()
    }

    /// Whether users can update their passwords: `Features::canUpdatePasswords()`.
    pub fn can_update_passwords() -> bool {
        Self::enabled(Self::UPDATE_PASSWORDS)
    }

    /// Whether users can manage two-factor authentication:
    /// `Features::canManageTwoFactorAuthentication()`.
    pub fn can_manage_two_factor_authentication() -> bool {
        Self::enabled(Self::TWO_FACTOR_AUTHENTICATION)
    }

    /// Whether users can manage passkeys: `Features::canManagePasskeys()`.
    pub fn can_manage_passkeys() -> bool {
        Self::enabled(Self::PASSKEYS)
    }

    /// The two-factor options of `config`, when two-factor authentication is enabled.
    pub fn two_factor_options(config: &FortifyConfig) -> Option<&TwoFactorOptions> {
        config.features.iter().find_map(|feature| match feature {
            Feature::TwoFactorAuthentication(options) => Some(options),
            _ => None,
        })
    }

    fn find<'a>(config: &'a FortifyConfig, feature: &str) -> Option<&'a Feature> {
        config.features.iter().find(|enabled| enabled.name() == feature)
    }
}
