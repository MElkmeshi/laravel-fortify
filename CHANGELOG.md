# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.2.1 — 2026-12-02

- Security: with a user model that doesn't declare the `two_factor_secret`, `two_factor_recovery_codes`, and `two_factor_confirmed_at` fields, enabling two-factor authentication answered `200` and stored a secret, but Fortify read no secret back: the QR code was `[]` and the login never asked for a code. The provider now refuses to boot when two-factor authentication is enabled and the model lacks those fields, and the two-factor actions and the login's two-factor step fail instead of skipping the check. The README no longer says the fields are optional.

## 0.2.0 — 2026-12-02

- Passkeys: `FortifyServiceProvider::passkeys(PasskeysServiceProvider::new())` registers the passkey routes of Fortify 1.44 with laravel-passkey, under Fortify's paths, limiter and middleware; `PasskeyAuthenticatable` and `PasskeysServiceProvider` are re-exported.
- `fortify:install` writes the actions and the provider, and adds the provider to `src/app.rs`.
- `rules::Password` (`Laravel\Fortify\Rules\Password`) and `ensure_two_factor_state_is_valid` (`InteractsWithTwoFactorState`).

## 0.1.0 — 2026-12-02

First release.
