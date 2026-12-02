//! The files `fortify:install` writes compile against an application with the documented `User`.

mod common;

mod models {
    pub use crate::common::User;
}

#[path = "../stubs/mod.rs"]
pub mod fortify_actions;

#[path = "../stubs/fortify.rs"]
pub mod fortify_provider;

mod actions {
    pub use super::fortify_actions as fortify;
}

mod providers {
    pub use super::fortify_provider as fortify;
}

use laravel::testing::prelude::*;

fn installed() -> Application {
    common::configure_with(
        providers::fortify::provider()
            .must_verify_email()
            .login_view_using(|_| Ok(laravel::http::IntoResponse::into_response("login page"))),
    )
    .create()
}

#[laravel::test(app = installed)]
async fn the_published_actions_register_users(app: Application) -> laravel::Result<()> {
    app.post("/register")
        .json(serde_json::json!({ "name": "Taylor", "email": "taylor@laravel.com", "password": "password", "password_confirmation": "password" }))
        .await
        .assert_status(201);
    let _ = actions::fortify::CreateNewUser;
    Ok(())
}
