# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased

## 0.2.0 — 2026-12-02

- Passkeys: `FortifyServiceProvider::passkeys(PasskeysServiceProvider::new())` registers the passkey routes of Fortify 1.44 with laravel-passkey, under Fortify's paths, limiter and middleware; `PasskeyAuthenticatable` and `PasskeysServiceProvider` are re-exported.
- `fortify:install` writes the actions and the provider, and adds the provider to `src/app.rs`.
- `rules::Password` (`Laravel\Fortify\Rules\Password`) and `ensure_two_factor_state_is_valid` (`InteractsWithTwoFactorState`).

## 0.1.0 — 2026-12-02

First release.
