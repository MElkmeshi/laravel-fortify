mod common;

use common::{create_user, current_code, find};
use laravel::http::middleware::Throttle;
use laravel::testing::prelude::*;
use laravel_fortify::events::{
    RecoveryCodeReplaced, TwoFactorAuthenticationChallenged, TwoFactorAuthenticationDisabled,
    TwoFactorAuthenticationEnabled,
};
use laravel_fortify::{Feature, FortifyConfig, ThrottleTwoFactorChallenge, TwoFactorAuthenticatable, TwoFactorOptions};

#[laravel::test(app = common::create)]
async fn two_factor_authentication_can_be_enabled_and_disabled(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake()
        .only::<TwoFactorAuthenticationEnabled<common::User>>()
        .only::<TwoFactorAuthenticationDisabled<common::User>>();
    let user = create_user("taylor@laravel.com").await?;

    app.get("/user/two-factor-qr-code")
        .acting_as(&user)
        .await
        .assert_ok()
        .assert_exact_json(serde_json::json!([]));

    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_ok();

    let user = find(user.id).await?;
    assert!(user.two_factor_secret.is_some());
    assert!(user.has_enabled_two_factor_authentication());
    assert_eq!(user.recovery_codes().await?.len(), 8);
    events.assert_dispatched::<TwoFactorAuthenticationEnabled<common::User>>();

    let qr = app.get("/user/two-factor-qr-code").acting_as(&user).await;
    qr.assert_ok();
    assert!(qr.json()["svg"].as_str().unwrap_or_default().starts_with("<svg"));
    assert!(
        qr.json()["url"]
            .as_str()
            .unwrap_or_default()
            .starts_with("otpauth://totp/Laravel:taylor%40laravel.com?secret=")
    );

    let secret = app.get("/user/two-factor-secret-key").acting_as(&user).await;
    secret.assert_ok();
    assert_eq!(secret.json()["secretKey"].as_str().map(str::len), Some(16));

    let codes = app.get("/user/two-factor-recovery-codes").acting_as(&user).await;
    codes.assert_ok();
    assert_eq!(codes.json().as_array().map(Vec::len), Some(8));

    app.post("/user/two-factor-recovery-codes")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_ok();
    assert_ne!(
        find(user.id).await?.recovery_codes().await?,
        user.recovery_codes().await?
    );

    app.delete("/user/two-factor-authentication")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_ok();
    let user = find(user.id).await?;
    assert!(user.two_factor_secret.is_none());
    assert!(user.two_factor_recovery_codes.is_none());
    events.assert_dispatched::<TwoFactorAuthenticationDisabled<common::User>>();

    app.get("/user/two-factor-secret-key")
        .acting_as(&user)
        .await
        .assert_not_found();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn users_with_two_factor_are_challenged(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<TwoFactorAuthenticationChallenged<common::User>>();
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;

    let login = app
        .post("/login")
        .form([
            ("email", "taylor@laravel.com"),
            ("password", "secret"),
            ("remember", "on"),
        ])
        .await;
    login.assert_redirect_to("/two-factor-challenge").assert_guest();
    events.assert_dispatched::<TwoFactorAuthenticationChallenged<common::User>>();

    app.get("/two-factor-challenge")
        .with_cookies_from(&login)
        .await
        .assert_ok()
        .assert_see("two factor challenge page");

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "code": "000000x" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.code.0",
            "The provided two factor authentication code was invalid.",
        );

    let response = app
        .post("/two-factor-challenge")
        .with_cookies_from(&login)
        .form([("code", current_code(&user).await?)])
        .await;
    response.assert_redirect_to("/home").assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_is_throttled_for_each_challenged_user(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;

    let login = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;

    for _ in 0..ThrottleTwoFactorChallenge::PER_MINUTE {
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .json(serde_json::json!({ "code": "000000" }))
            .await
            .assert_status(422);
    }

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "code": current_code(&user).await? }))
        .await
        .assert_status(429)
        .assert_guest();

    let new_session = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;
    app.post("/two-factor-challenge")
        .with_cookies_from(&new_session)
        .json(serde_json::json!({ "code": current_code(&user).await? }))
        .await
        .assert_status(429);

    let mut other = create_user("abigail@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut other, false).await?;
    let other_login = app
        .post("/login")
        .json(serde_json::json!({ "email": "abigail@laravel.com", "password": "secret" }))
        .await;
    app.post("/two-factor-challenge")
        .with_cookies_from(&other_login)
        .json(serde_json::json!({ "code": current_code(&other).await? }))
        .await
        .assert_no_content()
        .assert_authenticated_as(&other);

    Ok(())
}

fn named_two_factor_limiter() -> Application {
    common::configure_with(common::provider().limiter("two-factor", |_| Throttle::per_minute(2).by("everyone")))
        .with_config(|config, _| {
            config.section_mut::<FortifyConfig>().limiters.two_factor = Some("two-factor".to_owned());
        })
        .create()
}

#[laravel::test(app = named_two_factor_limiter)]
async fn a_configured_limiter_replaces_the_default_throttle(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;

    let login = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;

    for expected in [422, 422, 429] {
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .json(serde_json::json!({ "code": "000000" }))
            .await
            .assert_status(expected);
    }

    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_challenge_redirects_to_login_without_a_challenged_user(app: Application) {
    app.get("/two-factor-challenge")
        .await
        .assert_redirect_to("http://localhost/login");
}

#[laravel::test(app = common::create)]
async fn recovery_codes_log_users_in_once(app: Application) -> laravel::Result<()> {
    let events = laravel::event::fake().only::<RecoveryCodeReplaced<common::User>>();
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;
    let code = user.recovery_codes().await?[0].clone();

    let login = app
        .post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await;
    login.assert_ok().assert_json_path("two_factor", true);

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "recovery_code": "missing-code" }))
        .await
        .assert_status(422)
        .assert_json_path(
            "errors.recovery_code.0",
            "The provided two factor recovery code was invalid.",
        );

    app.post("/two-factor-challenge")
        .with_cookies_from(&login)
        .json(serde_json::json!({ "recovery_code": code }))
        .await
        .assert_no_content()
        .assert_authenticated_as(&user);

    let codes = find(user.id).await?.recovery_codes().await?;
    assert!(!codes.contains(&code));
    assert_eq!(codes.len(), 8);
    events.assert_dispatched::<RecoveryCodeReplaced<common::User>>();

    Ok(())
}

#[laravel::test(app = common::create)]
async fn codes_cannot_be_reused(app: Application) -> laravel::Result<()> {
    let mut user = create_user("taylor@laravel.com").await?;
    laravel_fortify::actions::enable_two_factor_authentication(&mut user, false).await?;
    let code = current_code(&user).await?;

    for expected in [204, 422] {
        let login = app
            .post("/login")
            .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
            .await;
        app.post("/two-factor-challenge")
            .with_cookies_from(&login)
            .json(serde_json::json!({ "code": code }))
            .await
            .assert_status(expected);
    }

    Ok(())
}

fn confirming() -> Application {
    common::configure()
        .with_config(|config, _| {
            config.section_mut::<FortifyConfig>().features = vec![
                Feature::Registration,
                Feature::EmailVerification,
                Feature::TwoFactorAuthentication(TwoFactorOptions::new().confirm(true).confirm_password(true)),
            ];
        })
        .create()
}

#[laravel::test(app = confirming)]
async fn two_factor_must_be_confirmed_when_configured(app: Application) -> laravel::Result<()> {
    let user = create_user("taylor@laravel.com").await?;

    // The management routes require a recent password confirmation...
    app.post("/user/two-factor-authentication")
        .acting_as(&user)
        .json(serde_json::json!({}))
        .await
        .assert_status(423);

    let confirmed = app
        .post("/user/confirm-password")
        .acting_as(&user)
        .json(serde_json::json!({ "password": "secret" }))
        .await;
    confirmed.assert_status(201);

    let enabled = app
        .post("/user/two-factor-authentication")
        .acting_as(&user)
        .with_cookies_from(&confirmed)
        .json(serde_json::json!({}))
        .await;
    enabled.assert_ok();
    let user = find(user.id).await?;
    assert!(!user.has_enabled_two_factor_authentication());

    // Unconfirmed two-factor authentication doesn't challenge the login...
    app.post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_ok()
        .assert_json_path("two_factor", false);

    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_cookies_from(&enabled)
        .json(serde_json::json!({ "code": "123456x" }))
        .await
        .assert_status(422);

    app.post("/user/confirmed-two-factor-authentication")
        .acting_as(&user)
        .with_cookies_from(&enabled)
        .json(serde_json::json!({ "code": current_code(&user).await? }))
        .await
        .assert_ok();
    assert!(find(user.id).await?.has_enabled_two_factor_authentication());

    app.post("/login")
        .json(serde_json::json!({ "email": "taylor@laravel.com", "password": "secret" }))
        .await
        .assert_ok()
        .assert_json_path("two_factor", true);

    Ok(())
}
