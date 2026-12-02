mod common;

use laravel::testing::prelude::*;
use laravel_fortify::{Feature, FortifyConfig, PasskeyOptions, PasskeysServiceProvider};
use serde_json::json;

fn with_passkeys(options: PasskeyOptions, register: bool) -> Application {
    let provider = if register {
        common::provider().passkeys(PasskeysServiceProvider::new())
    } else {
        common::provider()
    };
    common::configure_with(provider)
        .with_config(move |config, _| {
            let fortify = config.section_mut::<FortifyConfig>();
            fortify.features = vec![Feature::EmailVerification, Feature::Passkeys(options.clone())];
            fortify.paths.passkey.login_options = Some("/auth/passkeys/options".into());
        })
        .create()
}

fn confirming() -> Application {
    with_passkeys(PasskeyOptions::default(), true)
}

fn not_confirming() -> Application {
    with_passkeys(
        PasskeyOptions {
            confirm_password: Some(false),
        },
        true,
    )
}

fn without_provider() -> Application {
    with_passkeys(PasskeyOptions::default(), false)
}

#[laravel::test(app = confirming)]
async fn fortify_registers_the_passkey_routes_under_its_paths(app: Application) -> laravel::Result<()> {
    app.get("/auth/passkeys/options")
        .header("accept", "application/json")
        .await
        .assert_ok()
        .assert_json(json!({ "options": { "rpId": "localhost", "timeout": 60000 } }));
    app.get("/passkeys/login/options").await.assert_not_found();

    // Management needs a confirmed password by default...
    let user = common::create_user("taylor@laravel.com").await?;
    app.get("/user/passkeys/options")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_status(423);

    // ...and confirming with a passkey only needs the session.
    app.get("/passkeys/confirm/options")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_ok();
    Ok(())
}

#[laravel::test(app = not_confirming)]
async fn password_confirmation_can_be_turned_off(app: Application) -> laravel::Result<()> {
    let user = common::create_user("taylor@laravel.com").await?;
    app.get("/user/passkeys/options")
        .acting_as(&user)
        .header("accept", "application/json")
        .await
        .assert_ok();
    Ok(())
}

#[laravel::test(app = without_provider)]
async fn without_the_passkeys_provider_there_are_no_passkey_routes(app: Application) {
    app.get("/auth/passkeys/options").await.assert_not_found();
}
